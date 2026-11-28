//! Pure logic of the Traffic page: units, rate text, URL state, row order, rate history.

use std::collections::VecDeque;

/// Which table is shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Devices,
    Hosts,
}

/// Sort column (also the API's `sort` value).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sort {
    Rate,
    Down,
    Up,
}

impl Sort {
    pub fn as_str(self) -> &'static str {
        match self {
            Sort::Rate => "rate",
            Sort::Down => "down",
            Sort::Up => "up",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "rate" => Some(Sort::Rate),
            "down" => Some(Sort::Down),
            "up" => Some(Sort::Up),
            _ => None,
        }
    }
}

/// Everything the address bar holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrlState {
    pub view: Mode,
    pub device: Option<String>,
    pub sort: Sort,
}

impl Default for UrlState {
    fn default() -> Self {
        Self {
            view: Mode::Devices,
            device: None,
            sort: Sort::Rate,
        }
    }
}

fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn pct_encode(s: &str) -> String {
    s.bytes()
        .map(|c| match c {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b':' => {
                (c as char).to_string()
            }
            _ => format!("%{c:02X}"),
        })
        .collect()
}

impl UrlState {
    /// Parse `?view=&device=&sort=`; unknown values fall back to the defaults.
    pub fn parse(search: &str) -> Self {
        let mut st = UrlState::default();
        for kv in search.trim_start_matches('?').split('&') {
            let Some((k, v)) = kv.split_once('=') else {
                continue;
            };
            match k {
                "view" if v == "hosts" => st.view = Mode::Hosts,
                "device" if !v.is_empty() => st.device = Some(pct_decode(v)),
                "sort" => st.sort = Sort::parse(v).unwrap_or(Sort::Rate),
                _ => {}
            }
        }
        // A device only means something in the hosts view.
        if st.view == Mode::Devices {
            st.device = None;
        }
        st
    }

    /// The address for this state: defaults are left out.
    pub fn to_url(&self, path: &str) -> String {
        let mut q = Vec::new();
        if self.view == Mode::Hosts {
            q.push("view=hosts".to_string());
            if let Some(d) = &self.device {
                q.push(format!("device={}", pct_encode(d)));
            }
        }
        if self.sort != Sort::Rate {
            q.push(format!("sort={}", self.sort.as_str()));
        }
        if q.is_empty() {
            path.to_string()
        } else {
            format!("{path}?{}", q.join("&"))
        }
    }
}

/// Longest number text any formatter below can produce ("999", "99.9", "9.99"), in characters.
/// The `.rv` slot in `style/main.css` reserves at least this many `ch`; a test keeps them equal.
#[cfg(test)]
const VALUE_CHARS: usize = 4;
/// Longest unit text of the rate and byte formatters; the `.ru` slots reserve at least this.
#[cfg(test)]
const RATE_UNIT_CHARS: usize = 4;
#[cfg(test)]
const BYTE_UNIT_CHARS: usize = 2;

const BYTE_UNITS: [&str; 6] = ["kB", "MB", "GB", "TB", "PB", "EB"];
const RATE_UNITS: [&str; 5] = ["kbps", "Mbps", "Gbps", "Tbps", "Pbps"];

/// Three significant digits, rolling over to the next unit at 1000. The decimals follow the
/// rounded value, so 9.996 is "10.0" and 99.96 is "100", never "10.00" or "100.0". The last
/// unit saturates at 999.
fn three_sig(mut v: f64, units: &[&'static str]) -> (String, &'static str) {
    if !v.is_finite() {
        return ("999".to_string(), units[units.len() - 1]);
    }
    let mut u = 0;
    loop {
        // The first precision whose rounded text still has three significant digits at most.
        let fit = (0..=2usize).rev().find_map(|d| {
            let s = format!("{v:.d$}");
            let int = s.find('.').unwrap_or(s.len());
            (int + d <= 3).then_some(s)
        });
        match fit {
            Some(s) => return (s, units[u]),
            None if u + 1 < units.len() => {
                v /= 1000.0;
                u += 1;
            }
            None => return ("999".to_string(), units[u]),
        }
    }
}

/// Decimal SI bytes: `("412", "MB")`, `("1.07", "GB")`. Plain bytes have no decimals.
pub fn bytes_parts(n: u64) -> (String, &'static str) {
    if n < 1000 {
        return (n.to_string(), "B");
    }
    three_sig(n as f64 / 1000.0, &BYTE_UNITS)
}

pub fn bytes_text(n: u64) -> String {
    let (v, u) = bytes_parts(n);
    format!("{v} {u}")
}

/// A rate given in bytes per second, shown in bits per second. `None` below 1 kbps (idle).
pub fn rate_parts(bytes_per_s: f64) -> Option<(String, &'static str)> {
    let bits = bytes_per_s * 8.0;
    if bits.is_nan() || bits < 1000.0 {
        return None;
    }
    Some(three_sig(bits / 1000.0, &RATE_UNITS))
}

/// "94.3 Mbps", or "idle".
pub fn rate_text(bytes_per_s: f64) -> String {
    match rate_parts(bytes_per_s) {
        Some((v, u)) => format!("{v} {u}"),
        None => "idle".to_string(),
    }
}

/// Axis label for a rate in bits per second, without trailing zeros.
pub fn bits_axis(bits: f64) -> String {
    if bits < 1000.0 {
        return "0".to_string();
    }
    let (v, u) = three_sig(bits / 1000.0, &RATE_UNITS);
    let v = if v.contains('.') {
        v.trim_end_matches('0').trim_end_matches('.').to_string()
    } else {
        v
    };
    format!("{v} {u}")
}

/// Smallest 1, 2, 5 or 10 times a power of ten that holds `v` (at least `floor`).
pub fn nice_max(v: f64, floor: f64) -> f64 {
    let v = v.max(floor);
    let p = 10f64.powf(v.log10().floor());
    for m in [1.0, 2.0, 5.0, 10.0] {
        if v <= m * p {
            return m * p;
        }
    }
    10.0 * p
}

/// Share of the largest rate in view, in percent (0 to 100).
pub fn bar_pct(rate: f64, max: f64) -> f64 {
    if max <= 0.0 || !rate.is_finite() {
        0.0
    } else {
        (rate / max * 100.0).clamp(0.0, 100.0)
    }
}

/// "now", "12 s ago", "4 min ago", "3 h ago", "2 d ago".
pub fn ago_text(secs: i64) -> String {
    let s = secs.max(0);
    match s {
        0..=1 => "now".to_string(),
        2..=59 => format!("{s} s ago"),
        60..=3599 => format!("{} min ago", s / 60),
        3600..=86399 => format!("{} h ago", s / 3600),
        _ => format!("{} d ago", s / 86400),
    }
}

/// The name shown for a device everywhere on the page: its name, else its address without
/// the `i:`, `t:` or `x:` key prefix.
pub fn device_label(name: Option<&str>, id: &str) -> String {
    match name.map(str::trim).filter(|n| !n.is_empty()) {
        Some(n) => n.to_string(),
        None => match id.get(..2) {
            Some("i:" | "t:" | "x:") => id[2..].to_string(),
            _ => id.to_string(),
        },
    }
}

/// `s` cut to `max` characters with an ellipsis; the full text goes in a `title`.
pub fn clip(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
        out.push('\u{2026}');
        out
    }
}

/// The message of an error body: `error.message` of a JSON envelope, else the text itself.
pub fn error_text(raw: &str) -> String {
    serde_json::from_str::<serde_json::Value>(raw)
        .ok()
        .and_then(|v| v.pointer("/error/message")?.as_str().map(str::to_string))
        .unwrap_or_else(|| raw.to_string())
}

/// How the bytes of a row were handled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Handled {
    Decrypted,
    Tunnelled,
    Plain,
    Mixed,
    None,
}

impl Handled {
    pub fn label(self) -> &'static str {
        match self {
            Handled::Decrypted => "Decrypted",
            Handled::Tunnelled => "Tunnelled",
            Handled::Plain => "Plain HTTP",
            Handled::Mixed => "Mixed",
            Handled::None => "None",
        }
    }
}

/// The type holding at least 90 % of the bytes, else Mixed.
pub fn handled(decrypted: u64, tunnelled: u64, plain: u64) -> Handled {
    let total = decrypted + tunnelled + plain;
    if total == 0 {
        return Handled::None;
    }
    let big = |n: u64| n as u128 * 10 >= total as u128 * 9;
    if big(decrypted) {
        Handled::Decrypted
    } else if big(tunnelled) {
        Handled::Tunnelled
    } else if big(plain) {
        Handled::Plain
    } else {
        Handled::Mixed
    }
}

/// "Decrypted 98% · Tunnelled 2% · Plain 0%", plus the locally answered bytes when any.
pub fn handling_tip(decrypted: u64, tunnelled: u64, plain: u64, local_bytes: u64) -> String {
    let total = (decrypted + tunnelled + plain).max(1) as f64;
    let p = |n: u64| (n as f64 / total * 100.0).round() as u64;
    let mut s = format!(
        "Decrypted {}% \u{b7} Tunnelled {}% \u{b7} Plain {}%",
        p(decrypted),
        p(tunnelled),
        p(plain)
    );
    if local_bytes > 0 {
        s.push_str(&format!(
            ". Includes {} answered by Argus itself.",
            bytes_text(local_bytes)
        ));
    }
    s
}

/// Next display order. Rows already shown keep their place; rows that left the server's
/// answer drop out; new rows join at the end. When `resort` is set the server's order wins.
pub fn next_order(current: &[String], server: &[String], resort: bool) -> Vec<String> {
    if resort || current.is_empty() {
        return server.to_vec();
    }
    let mut out: Vec<String> = current
        .iter()
        .filter(|k| server.contains(k))
        .cloned()
        .collect();
    out.extend(server.iter().filter(|k| !current.contains(k)).cloned());
    out
}

/// Re-sorting is allowed every 5 s, and never while the pointer or focus is in the table.
pub const RESORT_MS: u64 = 5000;

pub fn resort_due(now_ms: u64, last_resort_ms: u64, interacting: bool) -> bool {
    !interacting && now_ms.saturating_sub(last_resort_ms) >= RESORT_MS
}

/// Poll period: the server's refresh interval, never faster than once a second.
pub fn poll_ms(interval_ms: u64) -> u32 {
    interval_ms.clamp(1000, 60_000) as u32
}

pub const HISTORY_LEN: usize = 60;

/// One minute of down and up rates (bits per second), one point per poll.
#[derive(Debug, Clone, Default)]
pub struct History {
    pub down: VecDeque<f64>,
    pub up: VecDeque<f64>,
}

impl History {
    pub fn push(&mut self, down_bps: f64, up_bps: f64) {
        for (q, v) in [(&mut self.down, down_bps), (&mut self.up, up_bps)] {
            q.push_back(v);
            while q.len() > HISTORY_LEN {
                q.pop_front();
            }
        }
    }
    pub fn clear(&mut self) {
        self.down.clear();
        self.up.clear();
    }
    pub fn max(&self) -> f64 {
        self.down
            .iter()
            .chain(self.up.iter())
            .cloned()
            .fold(0.0, f64::max)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytes_are_decimal_with_three_digits() {
        assert_eq!(bytes_text(0), "0 B");
        assert_eq!(bytes_text(999), "999 B");
        assert_eq!(bytes_text(1000), "1.00 kB");
        assert_eq!(bytes_text(412_000_000), "412 MB");
        assert_eq!(bytes_text(1_070_000_000), "1.07 GB");
        assert_eq!(bytes_text(12_340_000), "12.3 MB");
        // Rounding up to 1000 moves to the next unit.
        assert_eq!(bytes_text(999_700), "1.00 MB");
        assert_eq!(bytes_text(999_999_999), "1.00 GB");
    }

    #[test]
    fn rounding_never_makes_a_fourth_digit() {
        assert_eq!(bytes_text(9_996), "10.0 kB");
        assert_eq!(bytes_text(99_960), "100 kB");
        assert_eq!(bytes_text(999_400), "999 kB");
        assert_eq!(bytes_text(999_500), "1.00 MB");
        assert_eq!(rate_text(1_249.0), "9.99 kbps");
        assert_eq!(rate_text(1_249.5), "10.0 kbps");
        assert_eq!(rate_text(1_250.0), "10.0 kbps");
        assert_eq!(rate_text(12_493.0), "99.9 kbps");
        assert_eq!(rate_text(12_495.9), "100 kbps");
        assert_eq!(bytes_text(u64::MAX), "18.4 EB");
        assert_eq!(rate_text(f64::MAX), "999 Pbps");
    }

    /// The CSS slots must hold the longest text the formatters produce.
    #[test]
    fn formatter_lengths_fit_the_css_slots() {
        let (mut maxv, mut maxur, mut maxub) = (0, 0, 0);
        let mut n = 0u64;
        let mut vals = vec![];
        for e in 0..=19 {
            let p = 10f64.powi(e);
            for m in [
                1.0, 1.5, 9.0, 9.9, 9.94, 9.95, 9.99, 9.996, 9.9996, 99.4, 99.94, 99.95, 99.96,
                99.99, 99.999, 100.0, 999.4, 999.49, 999.5, 999.9, 999.999,
            ] {
                for d in [-1.0, 0.0, 1.0] {
                    vals.push((m * p + d).max(0.0));
                }
            }
        }
        for v in vals {
            n += 1;
            let (s, u) = bytes_parts(v as u64);
            maxv = maxv.max(s.len());
            maxub = maxub.max(u.len());
            assert!(s.len() <= VALUE_CHARS, "{v} -> {s} {u}");
            if let Some((s, u)) = rate_parts(v / 8.0) {
                maxur = maxur.max(u.len());
                assert!(s.len() <= VALUE_CHARS, "{v} -> {s} {u}");
            }
        }
        assert!(n > 1000);
        assert_eq!(
            (maxv, maxur, maxub),
            (VALUE_CHARS, RATE_UNIT_CHARS, BYTE_UNIT_CHARS)
        );
        let css = include_str!("../../../style/main.css");
        let width = |sel: &str| -> f64 {
            let at = css
                .find(sel)
                .unwrap_or_else(|| panic!("{sel} missing in css"));
            let rule = &css[at..css[at..].find('}').unwrap() + at];
            let w = rule.split("width:").nth(1).unwrap();
            w[..w.find("ch").unwrap()].parse().unwrap()
        };
        // Tabular digits are one `ch` each; a point is narrower than a digit.
        assert!(width(".trp .rv{") >= VALUE_CHARS as f64);
        assert!(width(".trp .ru{") >= RATE_UNIT_CHARS as f64);
        assert!(width(".trp .ru.b{") >= BYTE_UNIT_CHARS as f64);
        assert!(
            css.contains(".trp .rv{display:inline-block;width:"),
            "value slot is fixed, not min-width"
        );
    }

    #[test]
    fn rates_are_bits_and_idle_below_one_kbps() {
        assert_eq!(rate_text(0.0), "idle");
        assert_eq!(rate_text(124.0), "idle"); // 992 bps
        assert_eq!(rate_text(125.0), "1.00 kbps");
        assert_eq!(rate_text(1_000_000.0), "8.00 Mbps");
        assert_eq!(rate_text(11_790_000.0), "94.3 Mbps");
        assert_eq!(rate_text(125_000_000.0), "1.00 Gbps");
        assert_eq!(rate_text(f64::NAN), "idle");
        assert_eq!(rate_text(124_900.0), "999 kbps");
        assert_eq!(rate_text(124_990.0), "1.00 Mbps");
    }

    #[test]
    fn axis_and_nice_max() {
        assert_eq!(bits_axis(0.0), "0");
        assert_eq!(bits_axis(10_000_000.0), "10 Mbps");
        assert_eq!(bits_axis(500_000.0), "500 kbps");
        assert_eq!(bits_axis(2_500_000.0), "2.5 Mbps");
        assert_eq!(nice_max(8_300_000.0, 1_000.0), 10_000_000.0);
        assert_eq!(nice_max(1_200.0, 1_000_000.0), 1_000_000.0);
        assert_eq!(nice_max(23.0, 10.0), 50.0);
        assert_eq!(nice_max(20.0, 10.0), 20.0);
    }

    #[test]
    fn url_state_round_trips_and_omits_defaults() {
        assert_eq!(UrlState::parse(""), UrlState::default());
        assert_eq!(UrlState::default().to_url("/traffic"), "/traffic");
        let s = UrlState::parse("?view=hosts&device=i%3A10.0.0.5&sort=down");
        assert_eq!(s.view, Mode::Hosts);
        assert_eq!(s.device.as_deref(), Some("i:10.0.0.5"));
        assert_eq!(s.sort, Sort::Down);
        assert_eq!(
            s.to_url("/traffic"),
            "/traffic?view=hosts&device=i:10.0.0.5&sort=down"
        );
        // A device without the hosts view is dropped; bad values fall back.
        assert_eq!(UrlState::parse("?device=x:1&sort=zzz"), UrlState::default());
        assert_eq!(UrlState::parse("?view=bogus"), UrlState::default());
        let d = UrlState {
            view: Mode::Hosts,
            device: Some("x:7".into()),
            sort: Sort::Rate,
        };
        assert_eq!(UrlState::parse(&d.to_url("")), d);
    }

    #[test]
    fn handling_needs_ninety_percent() {
        assert_eq!(handled(98, 2, 0), Handled::Decrypted);
        assert_eq!(handled(0, 5, 0), Handled::Tunnelled);
        assert_eq!(handled(0, 0, 9), Handled::Plain);
        assert_eq!(handled(80, 20, 0), Handled::Mixed);
        assert_eq!(handled(90, 10, 0), Handled::Decrypted);
        assert_eq!(handled(0, 0, 0), Handled::None);
        assert_eq!(
            handling_tip(98, 2, 0, 0),
            "Decrypted 98% \u{b7} Tunnelled 2% \u{b7} Plain 0%"
        );
        assert!(
            handling_tip(1000, 0, 0, 2000).ends_with("Includes 2.00 kB answered by Argus itself.")
        );
    }

    #[test]
    fn order_holds_still_until_a_resort() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        let cur = s(&["a", "b", "c"]);
        // The server order changed, d is new and c left: keep a, b; d joins at the end.
        assert_eq!(
            next_order(&cur, &s(&["b", "d", "a"]), false),
            s(&["a", "b", "d"])
        );
        assert_eq!(
            next_order(&cur, &s(&["b", "d", "a"]), true),
            s(&["b", "d", "a"])
        );
        assert_eq!(next_order(&[], &s(&["x", "y"]), false), s(&["x", "y"]));
    }

    #[test]
    fn resort_is_throttled_and_blocked_by_interaction() {
        assert!(resort_due(10_000, 4_000, false));
        assert!(!resort_due(8_999, 4_000, false));
        assert!(!resort_due(60_000, 4_000, true));
    }

    #[test]
    fn history_keeps_one_minute() {
        let mut h = History::default();
        for i in 0..75 {
            h.push(i as f64, 1.0);
        }
        assert_eq!(h.down.len(), HISTORY_LEN);
        assert_eq!(h.down.front(), Some(&15.0));
        assert_eq!(h.max(), 74.0);
        h.clear();
        assert!(h.down.is_empty() && h.up.is_empty());
    }

    #[test]
    fn device_name_falls_back_to_the_address_without_its_prefix() {
        assert_eq!(device_label(Some("Pixel 8"), "t:abc"), "Pixel 8");
        assert_eq!(device_label(None, "i:127.0.0.9"), "127.0.0.9");
        assert_eq!(device_label(Some("  "), "x:ext-1"), "ext-1");
        assert_eq!(device_label(Some(""), "t:tok"), "tok");
        assert_eq!(device_label(None, "plain"), "plain");
        // A very long name is kept whole (the full text goes in `title`), and clip adds an ellipsis.
        let long = "A".repeat(120);
        assert_eq!(device_label(Some(&long), "i:1.1.1.1"), long);
        let c = clip(&long, 32);
        assert_eq!(c.chars().count(), 32);
        assert!(c.ends_with('\u{2026}'));
        assert_eq!(clip("short", 32), "short");
    }

    #[test]
    fn error_text_unwraps_the_envelope() {
        assert_eq!(error_text(r#"{"error":{"message":"boom"}}"#), "boom");
        assert_eq!(
            error_text(r#"{"error":{"code":"x","message":"bad"}}"#),
            "bad"
        );
        assert_eq!(error_text("plain failure"), "plain failure");
        assert_eq!(error_text("{}"), "{}");
    }

    #[test]
    fn small_helpers() {
        assert_eq!(bar_pct(50.0, 200.0), 25.0);
        assert_eq!(bar_pct(5.0, 0.0), 0.0);
        assert_eq!(ago_text(12), "12 s ago");
        assert_eq!(ago_text(-5), "now");
        assert_eq!(ago_text(1), "now");
        assert_eq!(ago_text(2), "2 s ago");
        assert_eq!(ago_text(125), "2 min ago");
        assert_eq!(ago_text(7200), "2 h ago");
        assert_eq!(poll_ms(500), 1000);
        assert_eq!(poll_ms(2500), 2500);
    }
}
