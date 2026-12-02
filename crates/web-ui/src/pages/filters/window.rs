//! The line viewer's window onto a list that can hold millions of lines: a few loaded pages
//! (never more than `MAX_CHUNKS`), the position maths of a scroll box that may be scaled down
//! when the list is taller than a browser allows, and what to fetch next. No DOM here.

use std::collections::VecDeque;

use api_types::ListLine;

/// Lines per request.
pub const PAGE: usize = 100;
/// Loaded pages kept at once; the ones farthest from the view are dropped.
pub const MAX_CHUNKS: usize = 6;
/// Lines fetched beyond the visible rows on each side before the user gets there.
pub const MARGIN: usize = 60;
/// Tallest scroll space we ask a browser for (Firefox stops near 17.8 million px).
pub const MAX_SCROLL_PX: f64 = 10_000_000.0;

/// One loaded page and the cursors that continue from its ends.
#[derive(Debug, Clone)]
pub struct Chunk {
    /// Position of `items[0]` among the matching lines.
    pub start: usize,
    pub items: Vec<ListLine>,
    pub prev: Option<String>,
    pub next: Option<String>,
}

impl Chunk {
    pub fn end(&self) -> usize {
        self.start + self.items.len()
    }
}

/// What the viewer must fetch for the rows it wants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Need {
    Nothing,
    /// The page after the loaded ones.
    Next(String),
    /// The page before the loaded ones.
    Prev(String),
    /// Too far from anything loaded: seek to this position.
    Jump(usize),
}

/// The loaded pages, contiguous and in order, and the number of matching lines in all.
#[derive(Debug, Clone, Default)]
pub struct Window {
    chunks: VecDeque<Chunk>,
    pub total: usize,
}

impl Window {
    pub fn is_empty(&self) -> bool {
        self.chunks.is_empty()
    }

    #[cfg(test)]
    pub fn pages(&self) -> usize {
        self.chunks.len()
    }

    /// First loaded position.
    pub fn start(&self) -> usize {
        self.chunks.front().map_or(0, |c| c.start)
    }

    /// One past the last loaded position.
    pub fn end(&self) -> usize {
        self.chunks.back().map_or(0, Chunk::end)
    }

    /// Lines held in memory.
    #[cfg(test)]
    pub fn held(&self) -> usize {
        self.chunks.iter().map(|c| c.items.len()).sum()
    }

    /// The line at `pos`, when its page is loaded.
    pub fn get(&self, pos: usize) -> Option<&ListLine> {
        self.chunks
            .iter()
            .find(|c| pos >= c.start && pos < c.end())
            .map(|c| &c.items[pos - c.start])
    }

    /// Start over from one page (a seek or a restart).
    pub fn replace(&mut self, chunk: Chunk, total: usize) {
        self.chunks.clear();
        self.chunks.push_back(chunk);
        self.total = total;
    }

    /// Add the page that follows the loaded ones; false when it does not join up.
    pub fn append(&mut self, chunk: Chunk, total: usize, focus: usize) -> bool {
        if chunk.start != self.end() {
            return false;
        }
        self.chunks.push_back(chunk);
        self.total = total;
        self.trim(focus);
        true
    }

    /// Add the page that precedes the loaded ones; false when it does not join up.
    pub fn prepend(&mut self, chunk: Chunk, total: usize, focus: usize) -> bool {
        if chunk.end() != self.start() {
            return false;
        }
        self.chunks.push_front(chunk);
        self.total = total;
        self.trim(focus);
        true
    }

    /// Drop pages from whichever end is farther from `focus` until `MAX_CHUNKS` remain.
    fn trim(&mut self, focus: usize) {
        while self.chunks.len() > MAX_CHUNKS {
            let (first, last) = (&self.chunks[0], &self.chunks[self.chunks.len() - 1]);
            let from_front = focus.saturating_sub(first.end());
            let from_back = last.start.saturating_sub(focus);
            if from_front >= from_back {
                self.chunks.pop_front();
            } else {
                self.chunks.pop_back();
            }
        }
    }

    /// What to fetch so that positions `want_start..want_end` are loaded.
    pub fn need(&self, want_start: usize, want_end: usize) -> Need {
        let want_end = want_end.min(self.total);
        if self.total == 0 || want_start >= want_end {
            return Need::Nothing;
        }
        if self.chunks.is_empty() {
            return Need::Jump(want_start);
        }
        let (start, end) = (self.start(), self.end());
        let before = want_start < start;
        let after = want_end > end;
        if !before && !after {
            return Need::Nothing;
        }
        // Disjoint from what is loaded (further than one page away): seek instead of paging
        // through everything in between.
        if want_start > end + PAGE || want_end + PAGE < start {
            return Need::Jump(want_start);
        }
        let prev = self.chunks.front().and_then(|c| c.prev.clone());
        let next = self.chunks.back().and_then(|c| c.next.clone());
        // Both sides are short: the side the view is nearest to goes first.
        let centre = (want_start + want_end) / 2;
        let prefer_prev = centre < (start + end) / 2;
        match (before, after, prev, next) {
            (true, true, Some(p), Some(n)) => {
                if prefer_prev {
                    Need::Prev(p)
                } else {
                    Need::Next(n)
                }
            }
            (true, _, Some(p), _) => Need::Prev(p),
            (_, true, _, Some(n)) => Need::Next(n),
            // The ends of the list: nothing more to fetch there.
            _ => Need::Nothing,
        }
    }
}

/// Height of the lines box: its rows, never more than `cap`. A list of one line is one row tall.
pub fn box_height(rows: usize, row_h: f64, cap: f64) -> f64 {
    (rows as f64 * row_h).min(cap.max(row_h))
}

/// The tallest the lines box may be in a window `inner_h` px tall: 62% of it, between 240 and
/// 640 px. The CSS sets no height of its own, so this is exactly what the box measures.
pub fn cap_for_window(inner_h: f64) -> f64 {
    (inner_h * 0.62).clamp(240.0, 640.0).round()
}

/// Where a scroll box of `total` rows of `row_h` px, `view_h` px tall, is looking.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Geometry {
    pub total: usize,
    pub row_h: f64,
    pub view_h: f64,
}

impl Geometry {
    /// Height of the scroll space: all rows, but never more than `MAX_SCROLL_PX`.
    pub fn space_px(&self) -> f64 {
        (self.total as f64 * self.row_h).clamp(self.view_h, MAX_SCROLL_PX.max(self.view_h))
    }

    /// Rows are shown at their natural size (the scroll space is not scaled down).
    fn ratio(&self) -> f64 {
        let natural = self.total as f64 * self.row_h - self.view_h;
        let room = self.space_px() - self.view_h;
        if natural <= 0.0 || room <= 0.0 {
            1.0
        } else {
            natural / room
        }
    }

    /// The row at the top of the view, and how far into it the view starts (0..1).
    pub fn top_row(&self, scroll_top: f64) -> (usize, f64) {
        if self.total == 0 {
            return (0, 0.0);
        }
        let px = (scroll_top.max(0.0) * self.ratio()) / self.row_h;
        let last = self.total.saturating_sub(1) as f64;
        let px = px.min(last);
        (px.floor() as usize, px - px.floor())
    }

    /// The `scrollTop` that puts row `pos` at the top of the view.
    pub fn scroll_for(&self, pos: usize) -> f64 {
        let max_top = (self.space_px() - self.view_h).max(0.0);
        ((pos as f64 * self.row_h) / self.ratio()).min(max_top)
    }

    /// Rows that fit in the view (one more for the partial row at the bottom).
    pub fn visible(&self) -> usize {
        (self.view_h / self.row_h).ceil() as usize + 1
    }
}

/// The span of positions to have loaded when the view starts at `first`.
pub fn wanted(first: usize, visible: usize) -> (usize, usize) {
    (first.saturating_sub(MARGIN), first + visible + MARGIN)
}

#[cfg(test)]
mod tests {
    use super::{box_height, cap_for_window};

    #[test]
    fn the_cap_follows_the_window_within_bounds() {
        assert_eq!(cap_for_window(900.0), 558.0);
        assert_eq!(cap_for_window(300.0), 240.0);
        assert_eq!(cap_for_window(2000.0), 640.0);
    }

    #[test]
    fn the_box_is_as_tall_as_its_rows_up_to_the_cap() {
        assert_eq!(box_height(0, 36.0, 560.0), 0.0);
        assert_eq!(box_height(1, 36.0, 560.0), 36.0);
        assert_eq!(box_height(3, 104.0, 560.0), 312.0);
        assert_eq!(box_height(225_000, 36.0, 560.0), 560.0);
    }

    use super::*;

    fn line(n: usize) -> ListLine {
        ListLine {
            line: n,
            status: "network".into(),
            rule: format!("||r{n}.test^"),
            kind: None,
            state: None,
            reason: None,
            stage: None,
            list: None,
            of_line: None,
            variant: None,
            ip: false,
        }
    }

    fn chunk(start: usize, n: usize, total: usize) -> Chunk {
        Chunk {
            start,
            items: (start..start + n).map(|i| line(i + 1)).collect(),
            prev: (start > 0).then(|| format!("p{start}")),
            next: (start + n < total).then(|| format!("n{}", start + n)),
        }
    }

    #[test]
    fn paging_down_never_holds_more_than_the_bound() {
        let total = 1_100_000;
        let mut w = Window::default();
        w.replace(chunk(0, PAGE, total), total);
        let mut pos = PAGE;
        for _ in 0..2000 {
            let focus = pos;
            assert!(w.append(chunk(pos, PAGE, total), total, focus));
            pos += PAGE;
            assert!(w.pages() <= MAX_CHUNKS && w.held() <= MAX_CHUNKS * PAGE);
        }
        assert_eq!(w.end(), pos);
        assert_eq!(
            w.start(),
            pos - MAX_CHUNKS * PAGE,
            "the far (top) pages were dropped"
        );
        assert!(w.get(0).is_none() && w.get(pos - 1).is_some());
    }

    #[test]
    fn scrolling_back_refetches_the_dropped_pages_by_cursor() {
        let total = 10_000;
        let mut w = Window::default();
        w.replace(chunk(0, PAGE, total), total);
        for i in 1..20 {
            w.append(chunk(i * PAGE, PAGE, total), total, i * PAGE);
        }
        let top = w.start();
        assert!(top > 0);
        // The view returns just above what is held: previous page by its cursor.
        assert_eq!(w.need(top - 30, top + 20), Need::Prev(format!("p{top}")));
        assert!(w.prepend(chunk(top - PAGE, PAGE, total), total, top - 30));
        assert_eq!(w.start(), top - PAGE);
        assert!(w.pages() <= MAX_CHUNKS);
        assert!(
            w.get(top - 1).is_some(),
            "the page just fetched is there again"
        );
        // A page that does not join up is refused.
        assert!(!w.prepend(chunk(0, PAGE, total), total, 0));
        assert!(!w.append(chunk(w.end() + PAGE, PAGE, total), total, 0));
    }

    #[test]
    fn needs_follow_the_view() {
        let total = 5_000;
        let mut w = Window::default();
        assert_eq!(
            w.need(0, 40),
            Need::Nothing,
            "nothing known yet: the first load decides"
        );
        w.total = total;
        assert_eq!(w.need(0, 40), Need::Jump(0));
        w.replace(chunk(1000, PAGE, total), total);
        assert_eq!(w.need(1010, 1050), Need::Nothing, "inside");
        assert_eq!(w.need(1070, 1130), Need::Next("n1100".into()));
        assert_eq!(w.need(960, 1040), Need::Prev("p1000".into()));
        assert_eq!(
            w.need(3000, 3040),
            Need::Jump(3000),
            "far away: seek, do not page"
        );
        assert_eq!(w.need(0, 40), Need::Jump(0));
        // At the end of the list nothing more is asked for.
        let mut e = Window::default();
        e.replace(chunk(4900, 100, total), total);
        assert_eq!(e.need(4950, 5200), Need::Nothing);
        // Both ends short: the nearer one first.
        let mut b = Window::default();
        b.replace(chunk(1000, 20, total), total);
        assert_eq!(b.need(970, 1030), Need::Prev("p1000".into()));
        assert_eq!(b.need(1000, 1060), Need::Next("n1020".into()));
    }

    #[test]
    fn a_list_taller_than_the_browser_allows_is_scaled_and_every_row_reachable() {
        let g = Geometry {
            total: 1_100_000,
            row_h: 36.0,
            view_h: 560.0,
        };
        assert!(g.space_px() <= MAX_SCROLL_PX);
        assert_eq!(g.top_row(0.0), (0, 0.0));
        let end = g.scroll_for(1_100_000 - g.visible());
        let (last_first, _) = g.top_row(end);
        assert!(
            last_first + g.visible() >= 1_099_990,
            "the end shows the last rows: {last_first}"
        );
        // The mapping round-trips to within a row, anywhere.
        for pos in [1usize, 777, 123_456, 600_000, 1_000_000] {
            let (back, _) = g.top_row(g.scroll_for(pos));
            assert!(back.abs_diff(pos) <= 2, "{pos} -> {back}");
        }
        // Scrolling is monotonic.
        let mut prev = 0;
        for px in (0..(g.space_px() as usize)).step_by(250_000) {
            let (r, _) = g.top_row(px as f64);
            assert!(r >= prev);
            prev = r;
        }
        // A short list is not scaled.
        let s = Geometry {
            total: 100,
            row_h: 36.0,
            view_h: 560.0,
        };
        assert_eq!(s.space_px(), 3600.0);
        assert_eq!(s.top_row(360.0), (10, 0.0));
        assert_eq!(s.scroll_for(10), 360.0);
        let empty = Geometry {
            total: 0,
            row_h: 36.0,
            view_h: 560.0,
        };
        assert_eq!((empty.space_px(), empty.top_row(100.0)), (560.0, (0, 0.0)));
    }

    #[test]
    fn the_wanted_span_reaches_a_margin_each_side() {
        assert_eq!(wanted(0, 20), (0, 20 + MARGIN));
        assert_eq!(wanted(1000, 20), (1000 - MARGIN, 1020 + MARGIN));
    }
}
