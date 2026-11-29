//! `scriptlet_call_text` writes the arguments of a `+js(...)` call; the engine's own reader
//! (adblock-rust's `parse_scriptlet_args`, reached here through a real engine) must give back
//! exactly the arguments that went in, for every representable argument, and the writer must
//! refuse the rest instead of writing something the reader would take differently.

use filter_engine::formats::{scriptlet_arg_text, scriptlet_call_text};
use filter_engine::{build_set, convert_ubo_sources, ListFormat, ListInput, SharedEngine};
use oxc_allocator::Allocator;
use oxc_ast::ast::{Argument, Expression, Statement};
use oxc_parser::Parser;
use oxc_span::SourceType;
use proptest::prelude::*;

const SRC: &str = r#"
import { registerScriptlet } from './base.js';
export function many(...args) { return args.join(''); }
registerScriptlet(many, { name: 'many.js' });
"#;

/// What the engine passes to `many(...)` for the rule text `rule` (`None` when it drops the rule).
fn read_back(rule: &str) -> Option<Vec<String>> {
    let e = SharedEngine::new();
    let json = serde_json::to_string(&convert_ubo_sources(&[SRC]).resources).unwrap();
    e.set_resources_from_json(&json).unwrap();
    build_set(&[ListInput {
        id: "l".into(),
        content: format!("{rule}\n"),
        format: ListFormat::Abp,
        allowlist: false,
        trusted: false,
        includes: Default::default(),
        source_url: None,
    }])
    .install_into(&e);
    let js = e.cosmetic_for("https://site.test/").injected_script;
    if js.is_empty() {
        return None;
    }
    let alloc = Allocator::default();
    let ret = Parser::new(&alloc, &js, SourceType::default().with_script(true)).parse();
    assert!(ret.errors.is_empty(), "does not parse: {js}");
    let mut out = None;
    let mut visit = |st: &Statement| {
        let Statement::ExpressionStatement(e) = st else {
            return;
        };
        let Expression::CallExpression(c) = &e.expression else {
            return;
        };
        let mut args = Vec::new();
        for a in &c.arguments {
            let Argument::StringLiteral(s) = a else {
                panic!("not a string literal: {js}");
            };
            args.push(s.value.to_string());
        }
        assert!(out.replace(args).is_none(), "two calls: {js}");
    };
    for st in &ret.program.body {
        match st {
            Statement::TryStatement(t) => t.block.body.iter().for_each(&mut visit),
            other => visit(other),
        }
    }
    out
}

fn round_trip(args: &[String]) -> Result<Option<Vec<String>>, &'static str> {
    let text = scriptlet_call_text("many", args)?;
    Ok(read_back(&format!("site.test##+js({text})")))
}

#[test]
fn the_review_examples_round_trip() {
    for args in [
        vec!["document.write", "'ad"],
        vec!["foo\\\\", "bar"],
        vec![" x "],
        vec!["a", "b"],
        vec!["\"q", "`r", "'s"],
        vec!["a,b", "c\\,d", "e\\\\"],
        vec!["", "x", ""],
        vec!["'", "\"", "`"],
        vec!["it's", "say \"hi\"", "`tick"],
        vec!["x\\\\", "y"],
        vec!["\\\\"],
        vec!["a", "b\\"],
        vec!["a", "b\\\\\\"],
        vec!["\\"],
        vec!["a)b", "#x", "$y", "##z"],
        vec!["é😀", "{a}", "{"],
    ] {
        let args: Vec<String> = args.into_iter().map(String::from).collect();
        match round_trip(&args) {
            Ok(got) => assert_eq!(got, Some(args.clone()), "{args:?}"),
            Err(why) => panic!("{args:?} refused: {why}"),
        }
    }
}

#[test]
fn what_cannot_be_carried_is_refused() {
    for bad in [
        "a\nb",
        "a\rb",
        "a\tb",
        "a\u{0}b",
        "a\u{2028}b",
        "a\u{2029}b",
        "a\u{7f}b",
        // starts with a quote and holds all three
        "'\"`",
        // ends in one backslash and needs quoting
        " x\\",
        "'a\\",
        "x\\",
    ] {
        assert!(scriptlet_arg_text(bad).is_err(), "{bad:?}");
    }
    assert!(scriptlet_call_text("x", &["{a}".to_string()]).is_err());
    assert!(scriptlet_call_text("x", &["{a}".to_string(), "b".to_string()]).is_ok());
}

fn arg() -> impl Strategy<Value = String> {
    proptest::collection::vec(
        prop_oneof![
            Just(','),
            Just('\''),
            Just('"'),
            Just('`'),
            Just('\\'),
            Just(' '),
            Just('a'),
            Just('b'),
            Just(')'),
            Just('('),
            Just('#'),
            Just('$'),
            Just('{'),
            Just('}'),
            Just('é'),
            Just('😀'),
            Just('/'),
        ],
        0..8,
    )
    .prop_map(|c| c.into_iter().collect())
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 400, ..ProptestConfig::default() })]

    #[test]
    fn written_arguments_read_back_exactly(args in proptest::collection::vec(arg(), 0..5)) {
        match round_trip(&args) {
            Ok(got) => prop_assert_eq!(got, Some(args)),
            // Refused only when no quote character is free, or one trailing backslash cannot
            // be quoted, or the single argument looks like the unsupported `{...}` object.
            Err(_) => {
                let single_object = args.len() == 1 && args[0].starts_with('{') && args[0].ends_with('}');
                let unquotable = args.iter().enumerate().any(|(i, a)| {
                    let trailing = a.chars().rev().take_while(|&c| c == '\\').count();
                    let last = i + 1 == args.len();
                    (trailing % 2 == 1
                        && (!last || a.starts_with(['\'', '"', '`', ' ']) || a.contains(',')))
                        || ['\'', '"', '`'].iter().all(|q| a.contains(*q))
                });
                prop_assert!(single_object || unquotable, "{args:?}");
            }
        }
    }
}
