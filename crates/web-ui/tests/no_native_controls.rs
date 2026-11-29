//! The UI draws its own dropdowns, switches and segmented controls: a native select, checkbox or
//! radio in the sources fails this test (use `Select`, `Switch`, `Segmented`).

use std::fs;
use std::path::{Path, PathBuf};

use regex::Regex;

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

/// Native controls found in `src`, as "what" labels. Spaces around `=`, unquoted values, escaped
/// quotes and `attr:type=` spellings all match.
fn native_controls(src: &str) -> Vec<&'static str> {
    let rules: [(&str, &str); 4] = [
        (r"<\s*select\b", "native <select>"),
        (
            r#"(?i)\btype\s*=\s*\\?["']?\s*checkbox\b"#,
            "native checkbox",
        ),
        (r#"(?i)\btype\s*=\s*\\?["']?\s*radio\b"#, "native radio"),
        (r"\bHtmlSelectElement\b", "HtmlSelectElement"),
    ];
    rules
        .into_iter()
        .filter(|(re, _)| Regex::new(re).unwrap().is_match(src))
        .map(|(_, what)| what)
        .collect()
}

#[test]
fn scanner_matches_every_spelling_and_nothing_else() {
    for bad in [
        "<select class=x>",
        "< select>",
        "<input type=\"checkbox\" />",
        "<input type = \"checkbox\" />",
        "<input type=checkbox />",
        "<input attr:type=\"checkbox\" />",
        "<input attr:type = checkbox />",
        "<input type=\\\"radio\\\" />",
        "type='radio'",
        "let e: HtmlSelectElement;",
    ] {
        assert!(!native_controls(bad).is_empty(), "missed: {bad}");
    }
    for ok in [
        "<Select options=o />",
        "<selection>",
        "<input type=\"text\" />",
        "<input type=\"checkboxes\" />",
        "let subtype = radio;",
        "class=\"radio-row\"",
    ] {
        assert!(native_controls(ok).is_empty(), "false positive: {ok}");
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
        for what in native_controls(&src) {
            bad.push(format!(
                "{}: {what}",
                f.strip_prefix(&root).unwrap().display()
            ));
        }
    }
    assert!(bad.is_empty(), "native controls are not allowed: {bad:#?}");
}
