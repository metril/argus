//! The memory the rewrite pipeline may hold at once, over all responses.
//!
//! A response that buffers its body takes a [`Charge`] that grows with the buffer. The pool is a
//! semaphore of 64 KiB permits and is only ever tried, never waited on: when the pool cannot cover
//! another step the response is passed through untouched (and counted), so rewriting can slow
//! nothing down and cannot exhaust memory. The size is a live setting ([`Budget::resize`]).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Bytes per permit.
pub const UNIT: usize = 64 * 1024;
/// Default pool size, MiB.
pub const DEFAULT_MIB: usize = 256;

fn permits_for(bytes: usize) -> usize {
    bytes.div_ceil(UNIT)
}

struct Inner {
    sem: Arc<Semaphore>,
    /// Permits the pool is meant to have (free and held).
    size: AtomicUsize,
    /// Permits that a shrink could not take back because they were held; each is destroyed
    /// instead of returned when its holder lets go.
    debt: AtomicUsize,
    /// Serialises resizes.
    resize: parking_lot::Mutex<()>,
}

/// A pool of rewrite memory. Cloning shares it.
#[derive(Clone)]
pub struct Budget(Arc<Inner>);

static GLOBAL: OnceLock<Budget> = OnceLock::new();

/// The process-wide pool (256 MiB until [`Budget::resize`]).
pub fn global() -> &'static Budget {
    GLOBAL.get_or_init(|| Budget::with_bytes(DEFAULT_MIB << 20))
}

impl Budget {
    /// A pool of `bytes` (rounded up to whole permits).
    pub fn with_bytes(bytes: usize) -> Self {
        let n = permits_for(bytes);
        Budget(Arc::new(Inner {
            sem: Arc::new(Semaphore::new(n)),
            size: AtomicUsize::new(n),
            debt: AtomicUsize::new(0),
            resize: parking_lot::Mutex::new(()),
        }))
    }

    /// Pool size in bytes.
    pub fn capacity(&self) -> usize {
        self.0.size.load(Ordering::Relaxed) * UNIT
    }

    /// Bytes not charged right now (not counting what a pending shrink will still take back).
    pub fn available(&self) -> usize {
        self.0.sem.available_permits() * UNIT
    }

    /// Outstanding shrink debt, in bytes.
    pub fn debt(&self) -> usize {
        self.0.debt.load(Ordering::Relaxed) * UNIT
    }

    /// Change the size, live. Growing first cancels any debt, then adds permits. Shrinking takes
    /// back the free permits at once; what is held is owed and is destroyed as it is released.
    pub fn resize_bytes(&self, bytes: usize) {
        let _g = self.0.resize.lock();
        let target = permits_for(bytes);
        let cur = self.0.size.swap(target, Ordering::AcqRel);
        if target >= cur {
            let mut add = target - cur;
            // Computed and subtracted in one step: a holder letting go meanwhile lowers the debt
            // too, and subtracting a stale amount would wrap it.
            let mut owed = 0;
            let _ = self
                .0
                .debt
                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |d| {
                    owed = d.min(add);
                    Some(d - owed)
                });
            add -= owed;
            self.0.sem.add_permits(add);
        } else {
            let want = cur - target;
            let took = self.0.sem.forget_permits(want);
            self.0.debt.fetch_add(want - took, Ordering::AcqRel);
        }
    }

    /// Change the size to `mib` MiB.
    pub fn resize(&self, mib: usize) {
        self.resize_bytes(mib << 20);
    }

    /// An empty charge against this pool.
    pub fn charge(&self) -> Charge {
        Charge {
            budget: self.clone(),
            permit: None,
            held: 0,
        }
    }

    /// Take `n` permits back from a holder: destroyed while there is debt, returned otherwise.
    fn give_back(&self, permit: OwnedSemaphorePermit, n: usize) {
        let mut owed = 0;
        let _ = self
            .0
            .debt
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |d| {
                owed = d.min(n);
                Some(d - owed)
            });
        if owed == 0 {
            drop(permit);
        } else {
            permit.forget();
            self.0.sem.add_permits(n - owed);
        }
    }
}

/// Memory taken from a [`Budget`]; given back when dropped.
pub struct Charge {
    budget: Budget,
    permit: Option<OwnedSemaphorePermit>,
    held: usize,
}

impl Charge {
    /// Bytes held (whole permits).
    pub fn bytes(&self) -> usize {
        self.held * UNIT
    }

    /// Make the charge cover at least `bytes`. False, with the charge unchanged, when the pool
    /// cannot cover it right now (nothing waits).
    pub fn grow_to(&mut self, bytes: usize) -> bool {
        let need = permits_for(bytes);
        if need <= self.held {
            return true;
        }
        let Ok(extra) = self
            .budget
            .0
            .sem
            .clone()
            .try_acquire_many_owned((need - self.held) as u32)
        else {
            return false;
        };
        match &mut self.permit {
            Some(p) => p.merge(extra),
            None => self.permit = Some(extra),
        }
        self.held = need;
        true
    }

    /// Give back what is held beyond `bytes`.
    pub fn shrink_to(&mut self, bytes: usize) {
        let keep = permits_for(bytes);
        if keep >= self.held {
            return;
        }
        let give = self.held - keep;
        if let Some(p) = &mut self.permit {
            if let Some(part) = p.split(give) {
                self.budget.give_back(part, give);
            }
        }
        self.held = keep;
        if keep == 0 {
            self.permit = None;
        }
    }
}

impl Drop for Charge {
    fn drop(&mut self) {
        if let Some(p) = self.permit.take() {
            self.budget.give_back(p, self.held);
        }
    }
}

/// Apply the rewrite limits of the settings, live: the body cap of the body rules and the size of
/// the global memory pool.
pub fn apply_settings(perf: &common::config::PerformanceSettings) {
    ext_rules::set_body_cap(perf.rewrite_max_body_mib << 20);
    global().resize(perf.rewrite_memory_mib);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debt_never_underflows_under_concurrent_resize_and_release() {
        for _ in 0..200 {
            let b = Budget::with_bytes(64 * UNIT);
            let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let holders: Vec<_> = (0..3)
                .map(|_| {
                    let b = b.clone();
                    let stop = stop.clone();
                    std::thread::spawn(move || {
                        while !stop.load(Ordering::Relaxed) {
                            let mut c = b.charge();
                            let _ = c.grow_to(8 * UNIT);
                            c.shrink_to(UNIT);
                            drop(c);
                        }
                    })
                })
                .collect();
            for i in 0..400 {
                b.resize_bytes(if i % 2 == 0 { 4 * UNIT } else { 64 * UNIT });
                assert!(b.debt() < 1000 * UNIT, "debt wrapped");
            }
            stop.store(true, Ordering::Relaxed);
            for h in holders {
                h.join().unwrap();
            }
            b.resize_bytes(64 * UNIT);
            assert_eq!(b.debt(), 0);
            assert_eq!(b.available(), 64 * UNIT);
        }
    }

    #[test]
    fn budget_exhausted_passes_untouched() {
        let b = Budget::with_bytes(10 * UNIT);
        let mut a = b.charge();
        assert!(a.grow_to(6 * UNIT));
        let mut c = b.charge();
        assert!(!c.grow_to(5 * UNIT), "only 4 permits left");
        assert_eq!(c.bytes(), 0, "a failed grow takes nothing");
        assert!(c.grow_to(4 * UNIT));
        assert!(!a.grow_to(7 * UNIT), "the pool is empty");
        assert_eq!(b.available(), 0);
    }

    #[test]
    fn budget_released_on_error_and_drop() {
        let b = Budget::with_bytes(10 * UNIT);
        {
            let mut a = b.charge();
            assert!(a.grow_to(10 * UNIT));
            a.shrink_to(3 * UNIT);
            assert_eq!(b.available(), 7 * UNIT);
        }
        assert_eq!(b.available(), 10 * UNIT);
        // A task that is cancelled midway drops its charge with it.
        let b2 = b.clone();
        let t = std::thread::spawn(move || {
            let mut c = b2.charge();
            assert!(c.grow_to(5 * UNIT));
            panic!("handler failed");
        });
        assert!(t.join().is_err());
        assert_eq!(b.available(), 10 * UNIT);
    }

    #[test]
    fn budget_shrink_live_repays_debt() {
        let b = Budget::with_bytes(10 * UNIT);
        let mut a = b.charge();
        assert!(a.grow_to(8 * UNIT));
        b.resize_bytes(4 * UNIT);
        // 2 free permits were taken at once; 4 are owed by the holder.
        assert_eq!(b.available(), 0);
        assert_eq!(b.debt(), 4 * UNIT);
        assert_eq!(b.capacity(), 4 * UNIT);
        drop(a);
        // 8 released: 4 destroyed, 4 returned.
        assert_eq!(b.debt(), 0);
        assert_eq!(b.available(), 4 * UNIT);
        let mut c = b.charge();
        assert!(c.grow_to(4 * UNIT));
        assert!(!c.grow_to(5 * UNIT));
    }

    #[test]
    fn budget_grow_cancels_debt_first() {
        let b = Budget::with_bytes(10 * UNIT);
        let mut a = b.charge();
        assert!(a.grow_to(10 * UNIT));
        b.resize_bytes(4 * UNIT);
        assert_eq!(b.debt(), 6 * UNIT);
        b.resize_bytes(8 * UNIT);
        assert_eq!(b.debt(), 2 * UNIT);
        drop(a);
        assert_eq!(b.available(), 8 * UNIT);
    }
}
