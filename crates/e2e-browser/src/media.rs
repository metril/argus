//! Fixtures for the `no-large-media` browser tests: images and audio that really load once let through.

/// `n` bytes of a valid SVG image (a comment pads it): it loads with a size once it is let through.
pub fn svg_of(n: usize) -> Vec<u8> {
    let head = "<svg xmlns='http://www.w3.org/2000/svg' width='40' height='30'><rect width='40' height='30' fill='red'/><!--";
    let tail = "--></svg>";
    let pad = n.saturating_sub(head.len() + tail.len());
    format!("{head}{}{tail}", "x".repeat(pad)).into_bytes()
}

/// `n` bytes of a valid 8-bit mono WAV (silence): a media element reaches `loadedmetadata` on it.
pub fn wav_of(n: usize) -> Vec<u8> {
    let data = n.saturating_sub(44) as u32;
    let mut w = Vec::with_capacity(n);
    w.extend_from_slice(b"RIFF");
    w.extend_from_slice(&(36 + data).to_le_bytes());
    w.extend_from_slice(b"WAVEfmt ");
    w.extend_from_slice(&16u32.to_le_bytes());
    w.extend_from_slice(&1u16.to_le_bytes());
    w.extend_from_slice(&1u16.to_le_bytes());
    w.extend_from_slice(&8000u32.to_le_bytes());
    w.extend_from_slice(&8000u32.to_le_bytes());
    w.extend_from_slice(&1u16.to_le_bytes());
    w.extend_from_slice(&8u16.to_le_bytes());
    w.extend_from_slice(b"data");
    w.extend_from_slice(&data.to_le_bytes());
    w.resize(44 + data as usize, 128);
    w
}

/// A page with a large image, a small one and a large video; it reports what loaded in `data-st`.
pub const LM_PAGE: &str = r#"<!doctype html><title>lm</title><body style="margin:0">
<img id=big src="/big.svg" width=40 height=30> <img id=small src="/small.svg" width=40 height=30>
<video id=v preload=auto muted width=200 height=100></video>
<script>
// A new URL for every load of the page: a browser may keep media it already fetched (Firefox does across a reload).
const n = Number(sessionStorage.getItem('lm') || 0);
sessionStorage.setItem('lm', n + 1);
const st = {};
const out = () => document.body.setAttribute('data-st', Object.keys(st).sort().map((k) => k + '=' + st[k]).join(' '));
for (const id of ['big', 'small']) {
  const i = document.getElementById(id);
  const f = () => { st[id] = i.naturalWidth > 0 ? 'ok' : 'fail'; out(); };
  i.addEventListener('load', f); i.addEventListener('error', f);
  if (i.complete) f();
}
const v = document.getElementById('v');
v.addEventListener('loadedmetadata', () => { st.v = 'ok'; out(); });
v.addEventListener('error', () => { st.v = 'fail'; out(); });
v.src = '/big.wav?n=' + n;
</script>"#;
