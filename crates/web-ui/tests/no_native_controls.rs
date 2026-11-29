//! The UI draws its own dropdowns, switches and segmented controls: a native select, checkbox or
//! radio in the sources fails this test (use `Select`, `Switch`, `Segmented`).

use std::fs;
use std::path::{Path, PathBuf};

fn rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            rs_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

#[test]
fn no_native_select_checkbox_or_radio_in_the_sources() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rs_files(&root, &mut files);
    assert!(files.len() > 10, "sources not found");
    let mut bad = Vec::new();
    for f in files {
        let src = fs::read_to_string(&f).unwrap();
        let squeezed: String = src.split_whitespace().collect::<Vec<_>>().join(" ");
        for (needle, what) in [
            ("<select", "native <select>"),
            ("type=\"checkbox\"", "native checkbox"),
            ("type=\"radio\"", "native radio"),
            ("type=\\\"checkbox\\\"", "native checkbox"),
            ("type=\\\"radio\\\"", "native radio"),
            ("HtmlSelectElement", "HtmlSelectElement"),
        ] {
            if squeezed.contains(needle) {
                bad.push(format!(
                    "{}: {what}",
                    f.strip_prefix(&root).unwrap().display()
                ));
            }
        }
    }
    assert!(bad.is_empty(), "native controls are not allowed: {bad:#?}");
}
