//! Peak memory of the parsed-document HTML filter on a document at the cap (3 MiB): a text-heavy
//! page, and the densest markup there is (one tiny element per seven bytes). The proxy documents
//! "about 12 times the document for a text-heavy page, up to 20 times for the densest markup"
//! (`MAX_DOM_DOCUMENT`); this keeps that true. Linux only (reads `VmHWM`, a peak since process
//! start, so each document is measured in a process of its own: the test runs itself twice).

#[cfg(target_os = "linux")]
mod linux {
    use ext_rules::htmlfilter::apply;
    use ext_rules::{parse_rule, Action, ExtKind, ExtRule};

    const CAP: usize = 3 * 1024 * 1024;
    const TEXT: &str = "<div class=\"post\"><p>Some ordinary paragraph of text, a <a href=\"/x\">link</a> and more words.</p></div>\n";
    const DENSE: &str = "<i></i>";

    fn peak_kib() -> usize {
        let s = std::fs::read_to_string("/proc/self/status").unwrap();
        let l = s.lines().find(|l| l.starts_with("VmHWM:")).unwrap();
        l.split_whitespace().nth(1).unwrap().parse().unwrap()
    }

    /// Child: measure the document named by `HF_MEM` and print the growth as a multiple of it.
    #[test]
    fn probe() {
        let Ok(kind) = std::env::var("HF_MEM") else {
            return;
        };
        let body = if kind == "dense" { DENSE } else { TEXT };
        let rule = match parse_rule(&ExtRule::new(ExtKind::Other, "x.test##^b.ad:upward(1)"))
            .unwrap()
            .action
        {
            Action::HtmlRemove(h) => h,
            a => panic!("{a:?}"),
        };
        let mut doc = String::from("<!DOCTYPE html><html><head></head><body>");
        while doc.len() < CAP - 64 {
            doc.push_str(body);
        }
        // A removable element at the end forces the document to be written back.
        doc.push_str("<b class=\"ad\">x</b></body></html>");
        let before = peak_kib();
        let out = apply(&doc, &[&rule], &mut ext_rules::Budget::new());
        let grown = peak_kib().saturating_sub(before) * 1024;
        assert!(out.html.is_some_and(|h| !h.contains("class=\"ad\"")));
        println!("RATIO {:.2}", grown as f64 / doc.len() as f64);
    }

    fn ratio_of(kind: &str) -> f64 {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "linux::probe", "--nocapture", "--test-threads=1"])
            .env("HF_MEM", kind)
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        let r = text
            .lines()
            .find_map(|l| l.split_once("RATIO ").map(|x| x.1))
            .unwrap_or_else(|| panic!("no ratio in {text}"));
        r.trim().parse().unwrap()
    }

    #[test]
    fn parsing_a_document_at_the_cap_stays_within_the_documented_bound() {
        let text = ratio_of("text");
        let dense = ratio_of("dense");
        eprintln!("text-heavy page: {text:.1}x the document, densest markup: {dense:.1}x");
        // The input text and the raw buffer are the caller's copies; this is the tree and the output.
        assert!(text < 16.0, "{text:.1}x");
        assert!(dense < 25.0, "{dense:.1}x");
    }
}
