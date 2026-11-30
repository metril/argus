//! HTML filtering on a parsed document: uBO `##^selector` with its procedural operators and
//! AdGuard `$$` rules, for the rules that need ancestor, sibling or whole-document context
//! (the streaming rewriter cannot see those).
//!
//! The model is uBO's `html-filtering.js` (`PSelector`): a CSS selector picks the candidates,
//! then a chain of tasks maps every candidate to zero or more nodes (`:has-text`, `:if`,
//! `:if-not`, `:min-text-length`, `:upward` / `:nth-ancestor`, `:xpath`, `:content`, and the
//! selector text that follows an operator, which uBO calls `spath`); whatever comes out is
//! removed. AdGuard's `$$` attributes (`tag-content`, `wildcard`, `min-length`, `max-length`,
//! `parent-elements`, `parent-search-level`) compile to the same kind of task.
//!
//! The document is parsed by html5ever (through `scraper`), so selectors see the tree a browser
//! builds; the result is serialised back from that tree, as uBO does with `DOMParser`.

use std::collections::HashMap;

use ego_tree::NodeId;
use scraper::{ElementRef, Html, Node, Selector};

use crate::parse::{HtmlRemoval, RuleError, TextPred};
use crate::re::Budget;

/// Operators uBO's HTML filtering implements (`PSelector.prototype.operatorToTaskMap`).
const SUPPORTED_OPS: &[&str] = &[
    "content",
    "has",
    "has-text",
    "if",
    "if-not",
    "min-text-length",
    "not",
    "upward",
    "xpath",
];

/// Procedural operators of uBO's cosmetic syntax that its HTML filtering ignores (a rule using
/// one never matches there: `PSelectorVoidTask`) or cannot take (actions).
const IGNORED_OPS: &[&str] = &[
    "matches-attr",
    "matches-css",
    "matches-css-after",
    "matches-css-before",
    "matches-media",
    "matches-path",
    "matches-prop",
    "others",
    "shadow",
    "watch-attr",
    "remove",
    "remove-attr",
    "remove-class",
    "style",
];

/// Old names uBO normalises (`normalizedOperators`).
fn normalise(name: &str) -> &str {
    match name {
        "-abp-has" => "has",
        "-abp-contains" | "contains" => "has-text",
        "nth-ancestor" => "upward",
        "watch-attrs" => "watch-attr",
        n => n,
    }
}

fn is_op(name: &str) -> bool {
    let n = normalise(name);
    SUPPORTED_OPS.contains(&n) && n != "has" && n != "not" || IGNORED_OPS.contains(&n)
}

fn bad<T>(s: impl Into<String>) -> Result<T, RuleError> {
    Err(RuleError::Invalid(s.into()))
}

#[derive(Debug, Clone)]
enum Spath {
    /// Descendants of the node matching the selector (`node.querySelectorAll(text)`).
    Descendants(Selector),
    /// The selector text started with a combinator or a pseudo-class: matched with the node as
    /// `:scope`. `down` is a leading `>` (the node's own subtree); the rest look at the node's
    /// siblings or the node itself, inside its parent.
    Scoped { sel: Selector, down: bool },
}

#[derive(Debug, Clone)]
enum Upward {
    Levels(usize),
    Closest(Selector),
}

#[derive(Debug, Clone)]
enum Task {
    Spath(Spath),
    HasText(TextPred),
    /// A content condition on the element's markup (AdGuard `tag-content`, `:contains`).
    Content(TextPred),
    /// Length bounds on the element's markup (`min-length` / `max-length`).
    Len {
        min: usize,
        max: usize,
    },
    If(Box<Program>),
    IfNot(Box<Program>),
    MinTextLength(usize),
    Upward(Upward),
    Xpath(String),
    /// `:content(sel)`: the elements of a `<template>`'s content.
    Template(Selector),
    /// AdGuard `parent-elements`: the nearest listed ancestor within `level` levels replaces the
    /// element; none, and the element is kept.
    Parents {
        tags: Vec<String>,
        level: usize,
    },
}

/// A compiled selector with its task chain (uBO's `PSelector`).
#[derive(Debug, Clone)]
pub struct Program {
    css: String,
    sel: Option<Selector>,
    /// `css` begins with a combinator (only in nested programs): relative to the tested node.
    rel: Option<(Selector, bool)>,
    tasks: Vec<Task>,
}

enum Piece {
    Css(String),
    Op(String, String),
}

/// Index of the `)` closing the `(` at `open`, skipping quotes, escapes and nested groups.
pub(crate) fn close_paren(s: &str, open: usize) -> Option<usize> {
    let b = s.as_bytes();
    let (mut depth, mut i, mut quote) = (0i32, open, 0u8);
    while i < b.len() {
        let c = b[i];
        if c == b'\\' {
            i += 2;
            continue;
        }
        if quote != 0 {
            if c == quote {
                quote = 0;
            }
        } else if c == b'\'' || c == b'"' {
            quote = c;
        } else if c == b'(' {
            depth += 1;
        } else if c == b')' {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

/// Does `raw` hold a procedural operator (at any depth)?
fn has_op(raw: &str) -> bool {
    let b = raw.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b':'
            && b.get(i + 1)
                .is_some_and(|c| c.is_ascii_alphabetic() || *c == b'-')
        {
            let st = i + 1;
            let mut e = st;
            while e < b.len() && (b[e].is_ascii_alphanumeric() || b[e] == b'-' || b[e] == b'_') {
                e += 1;
            }
            if b.get(e) == Some(&b'(') && is_op(&raw[st..e].to_ascii_lowercase()) {
                return true;
            }
            i = e;
            continue;
        }
        i += 1;
    }
    false
}

/// Split a selector at its top-level procedural operators.
fn split_pieces(raw: &str) -> Result<Vec<Piece>, RuleError> {
    let b = raw.as_bytes();
    let (mut out, mut cur) = (Vec::new(), String::new());
    let (mut i, mut bracket, mut quote) = (0usize, 0i32, 0u8);
    let mut start = 0usize;
    while i < b.len() {
        let c = b[i];
        if c == b'\\' {
            i += 2;
            continue;
        }
        if quote != 0 {
            if c == quote {
                quote = 0;
            }
            i += 1;
            continue;
        }
        match c {
            b'\'' | b'"' => quote = c,
            b'[' => bracket += 1,
            b']' => bracket -= 1,
            b'(' => {
                // A group that is not an operator argument: skip it whole.
                if let Some(e) = close_paren(raw, i) {
                    i = e;
                }
            }
            b':' if bracket == 0
                && b.get(i + 1)
                    .is_some_and(|c| c.is_ascii_alphabetic() || *c == b'-') =>
            {
                let st = i + 1;
                let mut e = st;
                while e < b.len() && (b[e].is_ascii_alphanumeric() || b[e] == b'-' || b[e] == b'_')
                {
                    e += 1;
                }
                if b.get(e) == Some(&b'(') {
                    let name = raw[st..e].to_ascii_lowercase();
                    let close = close_paren(raw, e)
                        .ok_or_else(|| RuleError::Invalid(format!("unterminated :{name}(")))?;
                    let arg = &raw[e + 1..close];
                    let n = normalise(&name);
                    let procedural = is_op(&name) || ((n == "has" || n == "not") && has_op(arg));
                    if procedural {
                        cur.push_str(&raw[start..i]);
                        out.push(Piece::Css(std::mem::take(&mut cur)));
                        out.push(Piece::Op(n.to_string(), arg.to_string()));
                        start = close + 1;
                        i = close + 1;
                        continue;
                    }
                    if matches!(n, "is" | "where" | "matches" | "-webkit-any") && has_op(arg) {
                        return bad(format!("a procedural operator inside :{name}()"));
                    }
                    i = close;
                }
            }
            _ => {}
        }
        i += 1;
    }
    cur.push_str(&raw[start..]);
    out.push(Piece::Css(cur));
    Ok(out)
}

/// `/re/i` or a plain string, as uBO's `regexFromString` reads it (the plain one ignores case).
pub(crate) fn text_needle(arg: &str, fold_plain: bool) -> Result<TextPred, RuleError> {
    let a = arg.trim();
    if a.is_empty() {
        return bad("argument missing");
    }
    let a = if fold_plain {
        unquote(a)
    } else {
        a.to_string()
    };
    if a.len() > 2 && a.starts_with('/') {
        if let Some(i) = a.rfind('/') {
            if i > 0 && a[i + 1..].chars().all(|c| matches!(c, 'i' | 's')) {
                return crate::parse::re_from(&a)
                    .map(TextPred::Regex)
                    .map_err(crate::parse::unsupported_or_invalid);
            }
        }
    }
    Ok(if fold_plain {
        TextPred::ContainsFold(a.to_lowercase())
    } else {
        TextPred::Contains(a)
    })
}

/// uBO `unquoteString`: strip one pair of matching quotes, backslash-escapes of the quote and of
/// the backslash inside.
fn unquote(s: &str) -> String {
    let q = match s.chars().next() {
        Some(c @ ('\'' | '"')) if s.len() >= 2 && s.ends_with(c) => c,
        _ => return s.to_string(),
    };
    let inner = &s[1..s.len() - 1];
    let mut out = String::with_capacity(inner.len());
    let mut it = inner.chars().peekable();
    while let Some(c) = it.next() {
        if c == '\\' {
            match it.peek() {
                Some(&n) if n == q || n == '\\' => {
                    out.push(n);
                    it.next();
                    continue;
                }
                _ => {}
            }
        }
        out.push(c);
    }
    out
}

fn css(s: &str) -> Result<Selector, RuleError> {
    Selector::parse(s).map_err(|e| RuleError::Invalid(format!("bad selector `{}`: {e}", s.trim())))
}

impl Program {
    /// Compile a uBO HTML-filter selector (`##^…`).
    pub fn compile(raw: &str) -> Result<Self, RuleError> {
        Self::compile_with(raw, false)
    }

    fn compile_with(raw: &str, nested: bool) -> Result<Self, RuleError> {
        let raw = raw.trim();
        let lead = raw.trim_start();
        let relative = lead.starts_with(['>', '+', '~']);
        if relative && !nested {
            return bad("a relative selector is not allowed here");
        }
        let mut pieces = split_pieces(raw)?.into_iter();
        let Some(Piece::Css(first)) = pieces.next() else {
            return bad("empty selector");
        };
        let first = first.trim().to_string();
        let mut prog = Program {
            sel: None,
            rel: None,
            css: first.clone(),
            tasks: Vec::new(),
        };
        if !first.is_empty() {
            if relative {
                let down = lead.starts_with('>');
                prog.rel = Some((css(&format!(":scope {first}"))?, down));
            } else {
                prog.sel = Some(css(&first)?);
            }
        }
        for p in pieces {
            match p {
                Piece::Css(t) => {
                    let t = t.trim();
                    if t.is_empty() {
                        continue;
                    }
                    let scoped = t.starts_with(['+', '~', ':', '>']);
                    prog.tasks.push(Task::Spath(if scoped {
                        // `:first-child` joins the scope (`:scope:first-child`); a combinator
                        // follows it (`:scope + b`).
                        let sep = if t.starts_with(':') { "" } else { " " };
                        Spath::Scoped {
                            sel: css(&format!(":scope{sep}{t}"))?,
                            down: t.starts_with('>'),
                        }
                    } else {
                        Spath::Descendants(css(t)?)
                    }));
                }
                Piece::Op(name, arg) => prog.tasks.push(compile_op(&name, &arg)?),
            }
        }
        if prog.css.is_empty() && !nested {
            return bad("an HTML filter needs a selector before its first operator");
        }
        Ok(prog)
    }

    /// Selector text before the first operator.
    pub fn base_css(&self) -> &str {
        &self.css
    }

    /// Only `:has-text` operators follow the selector: the streaming rewriter can take it.
    pub(crate) fn text_only(&self) -> Option<Vec<TextPred>> {
        let mut out = Vec::new();
        for t in &self.tasks {
            match t {
                Task::HasText(p) => out.push(p.clone()),
                _ => return None,
            }
        }
        Some(out)
    }

    /// AdGuard `$$`: the selector with content, length and ancestor conditions.
    pub(crate) fn adguard(
        css_text: &str,
        content: Vec<TextPred>,
        min: usize,
        max: usize,
        bounded: bool,
        parents: Vec<String>,
        level: usize,
    ) -> Result<Self, RuleError> {
        let mut prog = Self::compile_with(css_text, false)?;
        for p in content {
            prog.tasks.push(Task::Content(p));
        }
        if bounded {
            prog.tasks.push(Task::Len { min, max });
        }
        if !parents.is_empty() {
            prog.tasks.push(Task::Parents {
                tags: parents,
                level,
            });
        }
        Ok(prog)
    }

    pub(crate) fn has_xpath(&self) -> bool {
        self.tasks.iter().any(|t| match t {
            Task::Xpath(_) => true,
            Task::If(p) | Task::IfNot(p) => p.has_xpath(),
            _ => false,
        })
    }

    /// Nothing but AdGuard content, length and ancestor conditions follow the selector.
    pub(crate) fn only_content_tasks(&self) -> bool {
        self.tasks.iter().all(|t| {
            matches!(
                t,
                Task::Content(_) | Task::Len { .. } | Task::Parents { .. }
            )
        })
    }

    /// Does anything here need the whole document (more than the streaming rewriter can do)?
    pub(crate) fn needs_document(&self) -> bool {
        !self.tasks.is_empty()
    }
}

fn compile_op(name: &str, arg: &str) -> Result<Task, RuleError> {
    let a = arg.trim();
    Ok(match name {
        "has-text" => Task::HasText(text_needle(a, true)?),
        "if" | "has" => {
            let p = Program::compile_with(a.trim_start_matches(":scope").trim_start(), true)?;
            Task::If(Box::new(p))
        }
        "if-not" | "not" => Task::IfNot(Box::new(Program::compile_with(a, true)?)),
        "min-text-length" => match a.parse::<usize>() {
            Ok(n) if a.bytes().all(|c| c.is_ascii_digit()) => Task::MinTextLength(n),
            _ => return bad(":min-text-length() takes a whole number"),
        },
        "upward" => match a.parse::<usize>() {
            Ok(n) if (1..256).contains(&n) => Task::Upward(Upward::Levels(n)),
            Ok(_) => return bad(":upward() takes a number from 1 to 255"),
            Err(_) => {
                if has_op(a) {
                    return bad(":upward() takes a plain selector");
                }
                Task::Upward(Upward::Closest(css(a)?))
            }
        },
        "xpath" => {
            let x = unquote(a);
            match sxd_xpath::Factory::new().build(&x) {
                Ok(Some(_)) => Task::Xpath(x),
                Ok(None) => return bad(":xpath() is empty"),
                Err(e) => return bad(format!("bad XPath `{x}`: {e}")),
            }
        }
        "content" => Task::Template(css(a)?),
        n if IGNORED_OPS.contains(&n) => {
            return Err(RuleError::Unsupported(format!(
                ":{n}() has no effect in uBO's HTML filtering (it ignores the operator), so the rule can never match"
            )))
        }
        n => return bad(format!("unknown operator :{n}()")),
    })
}

// ---- evaluation --------------------------------------------------------------------------

struct Cx<'h, 'x, 'b> {
    html: &'h Html,
    budget: &'b mut Budget,
    xp: Option<&'x XCx<'x>>,
}

impl<'h> Cx<'h, '_, '_> {
    fn el(&self, id: NodeId) -> Option<ElementRef<'h>> {
        self.html.tree.get(id).and_then(ElementRef::wrap)
    }
}

fn text_of(e: ElementRef<'_>) -> String {
    e.text().collect()
}

fn utf16_len(s: &str) -> usize {
    s.encode_utf16().count()
}

fn parent_el<'a>(e: ElementRef<'a>) -> Option<ElementRef<'a>> {
    e.parent().and_then(ElementRef::wrap)
}

/// Every element of the document, `<html>` included, in document order.
fn all_elements(html: &Html) -> impl Iterator<Item = ElementRef<'_>> {
    html.tree.root().descendants().filter_map(ElementRef::wrap)
}

impl Program {
    /// Candidate elements for `input` (`None`: the document).
    fn prime<'h>(&self, input: Option<ElementRef<'h>>, cx: &Cx<'h, '_, '_>) -> Vec<ElementRef<'h>> {
        let Some(node) = input else {
            return match &self.sel {
                Some(s) => all_elements(cx.html).filter(|e| s.matches(e)).collect(),
                None => Vec::new(),
            };
        };
        if let Some((s, down)) = &self.rel {
            return scoped(node, s, *down);
        }
        match &self.sel {
            None => vec![node],
            Some(s) => node.select(s).collect(),
        }
    }

    /// The nodes the program selects below `input`.
    fn exec_from<'h>(&self, input: Option<ElementRef<'h>>, cx: &mut Cx<'h, '_, '_>) -> Vec<NodeId> {
        let mut nodes: Vec<NodeId> = self.prime(input, cx).into_iter().map(|e| e.id()).collect();
        for t in &self.tasks {
            if nodes.is_empty() {
                break;
            }
            let mut out = Vec::new();
            for id in nodes {
                if let Some(e) = cx.el(id) {
                    transpose(t, e, cx, &mut out);
                }
            }
            nodes = out;
        }
        nodes
    }

    fn test<'h>(&self, node: ElementRef<'h>, cx: &mut Cx<'h, '_, '_>) -> bool {
        for cand in self.prime(Some(node), cx) {
            let mut cur = vec![cand.id()];
            for t in &self.tasks {
                let mut out = Vec::new();
                for id in cur {
                    if let Some(e) = cx.el(id) {
                        transpose(t, e, cx, &mut out);
                    }
                }
                cur = out;
                if cur.is_empty() {
                    break;
                }
            }
            if !cur.is_empty() {
                return true;
            }
        }
        false
    }
}

/// `node`'s relative selector (leading combinator or pseudo-class) as uBO's `qsa` reads it.
fn scoped<'h>(node: ElementRef<'h>, sel: &Selector, down: bool) -> Vec<ElementRef<'h>> {
    let scope = Some(node);
    if down {
        return node
            .descendants()
            .filter_map(ElementRef::wrap)
            .filter(|e| sel.matches_with_scope(e, scope))
            .collect();
    }
    match parent_el(node) {
        Some(p) => p
            .descendants()
            .filter_map(ElementRef::wrap)
            .filter(|e| sel.matches_with_scope(e, scope))
            .collect(),
        // `<html>` has no parent element: only the node itself can answer a bare pseudo-class.
        None => Some(node)
            .into_iter()
            .filter(|e| sel.matches_with_scope(e, scope))
            .collect(),
    }
}

fn transpose<'h>(t: &Task, node: ElementRef<'h>, cx: &mut Cx<'h, '_, '_>, out: &mut Vec<NodeId>) {
    match t {
        Task::Spath(Spath::Descendants(s)) => out.extend(node.select(s).map(|e| e.id())),
        Task::Spath(Spath::Scoped { sel, down }) => {
            out.extend(scoped(node, sel, *down).into_iter().map(|e| e.id()))
        }
        Task::HasText(p) => {
            if p.matches_with(&text_of(node), cx.budget).unwrap_or(false) {
                out.push(node.id());
            }
        }
        Task::Content(p) => {
            if p.matches_with(&node.inner_html(), cx.budget)
                .unwrap_or(false)
            {
                out.push(node.id());
            }
        }
        Task::Len { min, max } => {
            let n = utf16_len(&node.inner_html());
            if n >= *min && n <= *max {
                out.push(node.id());
            }
        }
        Task::If(p) => {
            if p.test(node, cx) {
                out.push(node.id());
            }
        }
        Task::IfNot(p) => {
            if !p.test(node, cx) {
                out.push(node.id());
            }
        }
        Task::MinTextLength(n) => {
            if utf16_len(&text_of(node)) >= *n {
                out.push(node.id());
            }
        }
        Task::Upward(Upward::Levels(n)) => {
            let mut cur = node;
            for _ in 0..*n {
                match parent_el(cur) {
                    Some(p) => cur = p,
                    None => return,
                }
            }
            out.push(cur.id());
        }
        Task::Upward(Upward::Closest(s)) => {
            let mut cur = parent_el(node);
            while let Some(e) = cur {
                if s.matches(&e) {
                    out.push(e.id());
                    return;
                }
                cur = parent_el(e);
            }
        }
        Task::Xpath(x) => {
            if let Some(xc) = cx.xp {
                out.extend(xc.eval(x, node.id()));
            }
        }
        Task::Template(s) => {
            if node.value().name() == "template" {
                out.extend(node.select(s).map(|e| e.id()));
            }
        }
        Task::Parents { tags, level } => {
            let mut cur = parent_el(node);
            for _ in 0..*level {
                let Some(p) = cur else { return };
                if tags.iter().any(|t| t == p.value().name()) {
                    out.push(p.id());
                    return;
                }
                cur = parent_el(p);
            }
        }
    }
}

// ---- XPath over the parsed tree ----------------------------------------------------------

/// The document as an XML tree `sxd_xpath` can query, with the mapping back to our nodes.
struct XCx<'d> {
    to_x: HashMap<NodeId, sxd_document::dom::Element<'d>>,
    #[allow(clippy::mutable_key_type)]
    from_x: HashMap<sxd_document::dom::Element<'d>, NodeId>,
    compiled: std::cell::RefCell<HashMap<String, Option<sxd_xpath::XPath>>>,
}

impl<'d> XCx<'d> {
    // `Element` hashes and compares by node identity (a pointer), never by what it holds.
    #[allow(clippy::mutable_key_type)]
    fn build(doc: sxd_document::dom::Document<'d>, html: &Html) -> Self {
        use ego_tree::iter::Edge;
        let mut to_x = HashMap::new();
        let mut from_x = HashMap::new();
        let mut stack: Vec<sxd_document::dom::Element<'d>> = Vec::new();
        for edge in html.tree.root().traverse() {
            match edge {
                Edge::Open(n) => match n.value() {
                    Node::Element(e) => {
                        let x = doc.create_element(e.name());
                        for (k, v) in e.attrs() {
                            x.set_attribute_value(k, v);
                        }
                        match stack.last() {
                            Some(p) => p.append_child(x),
                            None => doc.root().append_child(x),
                        }
                        to_x.insert(n.id(), x);
                        from_x.insert(x, n.id());
                        stack.push(x);
                    }
                    Node::Text(t) => {
                        if let Some(p) = stack.last() {
                            p.append_child(doc.create_text(t));
                        }
                    }
                    Node::Comment(c) => {
                        if let Some(p) = stack.last() {
                            p.append_child(doc.create_comment(c));
                        }
                    }
                    _ => {}
                },
                Edge::Close(n) => {
                    if n.value().is_element() {
                        stack.pop();
                    }
                }
            }
        }
        XCx {
            to_x,
            from_x,
            compiled: Default::default(),
        }
    }

    /// Elements `expr` selects with `node` as the context (non-elements are dropped, as uBO does).
    fn eval(&self, expr: &str, node: NodeId) -> Vec<NodeId> {
        let Some(&ctx) = self.to_x.get(&node) else {
            return Vec::new();
        };
        let mut cache = self.compiled.borrow_mut();
        let Some(xp) = cache
            .entry(expr.to_string())
            .or_insert_with(|| sxd_xpath::Factory::new().build(expr).ok().flatten())
            .as_ref()
        else {
            return Vec::new();
        };
        let context = sxd_xpath::Context::new();
        match xp.evaluate(&context, ctx) {
            Ok(sxd_xpath::Value::Nodeset(ns)) => ns
                .document_order()
                .into_iter()
                .filter_map(|n| match n {
                    sxd_xpath::nodeset::Node::Element(e) => self.from_x.get(&e).copied(),
                    _ => None,
                })
                .collect(),
            _ => Vec::new(),
        }
    }
}

// ---- applying rules to a document --------------------------------------------------------

/// What [`apply`] did to a document.
#[derive(Debug, Default)]
pub struct Applied {
    /// The serialised document, when at least one element was removed.
    pub html: Option<String>,
    /// Elements removed per input rule (same order as the rules).
    pub removed: Vec<usize>,
}

/// Run `rules` over the document `doc` (UTF-8): plain selectors first, then the ones with
/// operators, each rule on the tree as the earlier ones left it (uBO's order).
pub fn apply(doc: &str, rules: &[&HtmlRemoval], budget: &mut Budget) -> Applied {
    let mut html = Html::parse_document(doc);
    let mut removed = vec![0usize; rules.len()];
    let mut any = false;
    let order: Vec<usize> = (0..rules.len())
        .filter(|&i| !rules[i].program.needs_document())
        .chain((0..rules.len()).filter(|&i| rules[i].program.needs_document()))
        .collect();
    for i in order {
        let prog = &rules[i].program;
        let ids = {
            let pkg;
            let xcx;
            let xp = if prog.has_xpath() {
                pkg = sxd_document::Package::new();
                xcx = XCx::build(pkg.as_document(), &html);
                Some(&xcx)
            } else {
                None
            };
            let mut cx = Cx {
                html: &html,
                budget,
                xp,
            };
            prog.exec_from(None, &mut cx)
        };
        for id in ids {
            // A node already gone with an ancestor is not counted twice.
            let root = html.tree.root().id();
            let live = html.tree.get(id).is_some_and(|n| {
                n.value().is_element() && n.ancestors().last().is_some_and(|top| top.id() == root)
            });
            if live {
                if let Some(mut n) = html.tree.get_mut(id) {
                    n.detach();
                    removed[i] += 1;
                    any = true;
                }
            }
        }
    }
    Applied {
        html: any.then(|| html.html()),
        removed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::{parse_rule, Action};
    use crate::{ExtKind, ExtRule};

    fn rule(raw: &str) -> HtmlRemoval {
        let r = parse_rule(&ExtRule::new(ExtKind::Other, raw))
            .unwrap_or_else(|e| panic!("{raw}: {e:?}"));
        match r.action {
            Action::HtmlRemove(h) => h,
            a => panic!("not an HTML filter: {a:?}"),
        }
    }

    fn run(doc: &str, raws: &[&str]) -> String {
        let rs: Vec<HtmlRemoval> = raws.iter().map(|r| rule(r)).collect();
        let refs: Vec<&HtmlRemoval> = rs.iter().collect();
        apply(doc, &refs, &mut Budget::new())
            .html
            .unwrap_or_else(|| doc.to_string())
    }

    const PAGE: &str = "<!DOCTYPE html><html><head><title>t</title><script>var a='googletagmanager';</script><script>keep()</script></head><body class=\"x\"><div id=a><p>hello ad</p></div><div id=b><span>plain</span></div></body></html>";

    #[test]
    fn has_text_and_siblings_after_upward() {
        // riteaid.com shape: climb out of the body, then into the head's scripts.
        let out = run(
            PAGE,
            &["x.test##^html > body:not(.catalogsearch):upward(1) > head > script:has-text(googletagmanager)"],
        );
        assert!(!out.contains("googletagmanager") && out.contains("keep()"));
        assert!(out.starts_with("<!DOCTYPE html>"));
    }

    #[test]
    fn min_text_length_if_and_if_not() {
        assert!(!run(PAGE, &["x.test##^script:min-text-length(20)"]).contains("googletagmanager"));
        assert!(run(PAGE, &["x.test##^script:min-text-length(200)"]).contains("googletagmanager"));
        let out = run(PAGE, &["x.test##^div:if(p)"]);
        assert!(!out.contains("hello ad") && out.contains("plain"));
        let out = run(PAGE, &["x.test##^div:if-not(p)"]);
        assert!(out.contains("hello ad") && !out.contains("plain"));
    }

    #[test]
    fn native_has_is_not_and_xpath() {
        assert!(!run(PAGE, &["x.test##^div:has(> p)"]).contains("hello ad"));
        assert!(!run(PAGE, &["x.test##^div:not(:has(p))"]).contains("plain"));
        assert!(!run(PAGE, &["x.test##^script:is(:first-of-type)"]).contains("googletagmanager"));
        let out = run(PAGE, &["x.test##^div:xpath(//div[@id='b'])"]);
        assert!(!out.contains("plain") && out.contains("hello ad"));
    }

    #[test]
    fn upward_selector_and_has_text_is_case_insensitive() {
        let out = run(PAGE, &["x.test##^p:has-text(HELLO):upward(div)"]);
        assert!(!out.contains("hello ad") && out.contains("plain"));
    }

    const AD: &str = "<!DOCTYPE html><html><head></head><body><table><tr><td class=\"cell\"><div class=\"box\"><script data-src=\"/x/banner.js\">var promo = 1;</script></div></td></tr></table><div id=\"big\">0123456789012345678901234567890123456789</div><div id=\"small\">tiny banner</div><ul><li>a<li>b</ul></body></html>";

    #[test]
    fn adguard_attributes_follow_the_kb() {
        // `[attr="v"]` is a substring test (KB example), `[attr]` tests presence.
        let out = run(AD, &["x.test$$script[data-src=\"banner\"]"]);
        assert!(!out.contains("promo"));
        assert!(run(AD, &["x.test$$script[data-src=\"nothing\"]"]).contains("promo"));
        assert!(!run(AD, &["x.test$$script[data-src]"]).contains("promo"));
        // `tag-content` is a test on the element's markup, not only its text nodes.
        let out = run(AD, &["x.test$$td[tag-content=\"banner.js\"]"]);
        assert!(!out.contains("promo") && !out.contains("cell"), "{out}");
        let out = run(
            AD,
            &["x.test$$div[tag-content=\"banner\"][max-length=\"20\"]"],
        );
        assert!(
            !out.contains("tiny banner") && out.contains("0123456789"),
            "{out}"
        );
        let out = run(AD, &["x.test$$div[min-length=\"30\"]"]);
        assert!(
            !out.contains("0123456789") && out.contains("tiny banner"),
            "{out}"
        );
        let out = run(AD, &["x.test$$div[wildcard=\"*tiny*ner\"]"]);
        assert!(
            !out.contains("tiny banner") && out.contains("0123456789"),
            "{out}"
        );
        // `:contains()` takes its argument raw, regexes too; synonyms agree.
        for sel in [
            "div:contains(tiny banner)",
            "div:-abp-contains(tiny banner)",
            "div:has-text(tiny banner)",
            "div:contains(/TINY\\s+banner/i)",
        ] {
            let out = run(AD, &[&format!("x.test$${sel}")]);
            assert!(
                !out.contains("tiny banner") && out.contains("0123456789"),
                "{sel}: {out}"
            );
        }
        let out = run(AD, &["x.test$$div:contains(\"tiny)"]);
        assert!(out.contains("tiny banner"), "quotes are literal text");
    }

    #[test]
    fn parent_elements_pick_the_nearest_listed_ancestor() {
        // The script sits in div > td > tr > tbody > table; the search is three levels by default.
        let out = run(
            AD,
            &["x.test$$script[tag-content=\"promo\"][parent-elements=\"td,table\"]"],
        );
        assert!(
            !out.contains("promo") && !out.contains("cell") && out.contains("<table>"),
            "{out}"
        );
        // The first listed name counts as much as any other (AdGuard's own code skipped it).
        let out = run(
            AD,
            &["x.test$$script[tag-content=\"promo\"][parent-elements=\"div,table\"]"],
        );
        assert!(!out.contains("box") && out.contains("cell"), "{out}");
        // Out of reach (`table` is five levels up): the script stays.
        let out = run(
            AD,
            &["x.test$$script[tag-content=\"promo\"][parent-elements=\"table\"]"],
        );
        assert!(out.contains("promo"), "{out}");
        let out = run(AD, &["x.test$$script[tag-content=\"promo\"][parent-elements=\"table\"][parent-search-level=\"6\"]"]);
        assert!(!out.contains("promo") && !out.contains("<table>"), "{out}");
    }

    #[test]
    fn relative_selectors_siblings_and_template_content() {
        let out = run(PAGE, &["x.test##^div:if(> p)"]);
        assert!(!out.contains("hello ad") && out.contains("plain"));
        // `:upward(1)` then a sibling combinator reaches the next element.
        let out = run(PAGE, &["x.test##^p:upward(1) + div"]);
        assert!(!out.contains("plain") && out.contains("hello ad"), "{out}");
        let out = run(
            PAGE,
            &["x.test##^script:has-text(googletagmanager) + script"],
        );
        assert!(
            !out.contains("keep()") && out.contains("googletagmanager"),
            "{out}"
        );
        let doc = "<html><body><template><i class=\"t\">x</i></template><i class=\"t\">y</i></body></html>";
        let out = run(doc, &["x.test##^template:content(.t)"]);
        assert!(!out.contains(">x<") && out.contains(">y<"), "{out}");
    }

    #[test]
    fn exceptions_and_unchanged_documents() {
        let r = parse_rule(&ExtRule::new(
            ExtKind::Other,
            "x.test#@#^script:min-text-length(20)",
        ))
        .unwrap();
        assert!(r.exception && r.value == "script:min-text-length(20)");
        let rs = [rule("x.test##^div:if(.nope)")];
        let refs: Vec<&HtmlRemoval> = rs.iter().collect();
        let a = apply(PAGE, &refs, &mut Budget::new());
        assert!(a.html.is_none() && a.removed == vec![0]);
    }

    #[test]
    fn invalid_and_ignored_operators_are_reported() {
        let e = parse_rule(&ExtRule::new(
            ExtKind::Other,
            "x.test##^div:matches-css(display: none)",
        ));
        assert!(matches!(e, Err(RuleError::Unsupported(w)) if w.contains("matches-css")));
        let e = parse_rule(&ExtRule::new(ExtKind::Other, "x.test##^div:upward(0)"));
        assert!(matches!(e, Err(RuleError::Invalid(_))));
        let e = parse_rule(&ExtRule::new(ExtKind::Other, "x.test##^div:xpath(//[)"));
        assert!(matches!(e, Err(RuleError::Invalid(_))));
    }
}
