//! SVG sparkline: one or more series on a shared scale, a baseline, a mid gridline and a
//! last-point marker. The scale (`max`) and the axis labels (`fmt`) come from the caller.

use leptos::prelude::*;

const H: f64 = 168.0;
const PAD: f64 = 24.0;
const PADX: f64 = 8.0;

/// One drawn line. The first series also gets a soft area under it.
pub struct SparkSeries<'a> {
    pub points: &'a [f64],
    /// CSS colour, e.g. `var(--accent)`.
    pub color: &'static str,
}

pub fn sparkline(
    series: &[SparkSeries<'_>],
    max: f64,
    fmt: impl Fn(f64) -> String,
    // Width in CSS px of the axis-label gutter on the left (HTML labels keep their size).
    gutter: f64,
    // Width of the drawing in viewBox units (draw 1:1 so the height stays 168px).
    w: f64,
    label: String,
) -> impl IntoView {
    let max = if max > 0.0 { max } else { 1.0 };
    let n = series
        .iter()
        .map(|s| s.points.len())
        .max()
        .unwrap_or(0)
        .max(2) as f64;
    let x = |i: usize| PADX + (w - 2.0 * PADX) * (i as f64) / (n - 1.0);
    let y = |v: f64| H - PAD - (H - 2.0 * PAD) * (v.min(max) / max);
    let paths: Vec<_> = series
        .iter()
        .enumerate()
        .map(|(si, s)| {
            let line: String = s
                .points
                .iter()
                .enumerate()
                .map(|(i, v)| {
                    format!(
                        "{}{:.1},{:.1}",
                        if i == 0 { "M" } else { " L" },
                        x(i),
                        y(*v)
                    )
                })
                .collect();
            let area = if si > 0 || s.points.is_empty() {
                String::new()
            } else {
                format!(
                    "{line} L{:.1},{:.1} L{:.1},{:.1} Z",
                    x(s.points.len() - 1),
                    H - PAD,
                    x(0),
                    H - PAD
                )
            };
            let last = s.points.last().map(|v| (x(s.points.len() - 1), y(*v)));
            (line, area, last, s.color)
        })
        .collect();
    // Axis labels are HTML so they keep their size when the chart scales.
    let at = |v: f64| format!("top:{:.2}%", y(v) / H * 100.0);
    view! {
        <div class="spark-box" style=format!("grid-template-columns:{gutter}px minmax(0,1fr)")>
            <div class="spark-ax" aria-hidden="true">
                <span style=at(max)>{fmt(max)}</span>
                <span style=at(max / 2.0)>{fmt(max / 2.0)}</span>
                <span style=at(0.0)>{fmt(0.0)}</span>
            </div>
            <svg class="spark" viewBox=format!("0 0 {w} 168") role="img" aria-label=label>
                <line x1=PADX y1=H - PAD x2=w - PADX y2=H - PAD stroke="var(--line-strong)" />
                <line x1=PADX y1=y(max / 2.0) x2=w - PADX y2=y(max / 2.0) stroke="var(--line)" stroke-dasharray="3 4" />
                {paths.into_iter().map(|(line, area, last, color)| view! {
                    <path d=area fill="var(--accent-soft)" stroke="none" />
                    <path d=line fill="none" stroke=color stroke-width="2" stroke-linejoin="round" stroke-linecap="round" />
                    {last.map(|(cx, cy)| view! { <circle cx=cx cy=cy r="3.5" fill=color /> })}
                }).collect_view()}
            </svg>
        </div>
    }
}
