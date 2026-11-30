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
use std::hash::{BuildHasherDefault, Hasher};

use ego_tree::NodeId;
use scraper::{ElementRef, Html, Node, Selector};

pub use crate::meter::{Limits, Meter, Skip};
use crate::parse::{HtmlRemoval, RuleError, TextPred};
use crate::re::Budget;
use crate::xpath::XPath;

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

/// Deepest nesting of `:if()` / `:not()` / `:has()` in a rule.
const MAX_NESTING: usize = 8;

fn paren_depth(s: &str) -> usize {
    let (mut d, mut m) = (0usize, 0usize);
    for b in s.bytes() {
        match b {
            b'(' => {
                d += 1;
                m = m.max(d);
            }
            b')' => d = d.saturating_sub(1),
            _ => {}
        }
    }
    m
}

/// What a selector's matching cost grows with. The selector matcher cannot be interrupted inside
/// a match, so this is read from the selector text and charged before it runs.
#[derive(Debug, Clone, Copy, Default)]
struct Weight {
    /// `:has()`: looks into subtrees, so costs the depths.
    depth: bool,
    /// `~`, `:nth-*`, `:last-*`, `:only-*`: counts siblings, so costs the fan-outs squared. (`+`
    /// looks at one neighbour: O(1) per element, no charge.)
    fanout: bool,
    /// A descendant combinator (a space): walks up the ancestors of every element.
    descendant: bool,
}

impl Weight {
    fn of(s: &str) -> Weight {
        let b = s.as_bytes();
        let (mut sq, mut quote) = (0u32, 0u8);
        let mut w = Weight {
            depth: s.contains(":has(") || s.contains(":-abp-has("),
            fanout: s.contains('~')
                || s.contains(":nth-")
                || s.contains(":last-")
                || s.contains(":only-"),
            descendant: false,
        };
        let mut i = 0;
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
            } else if c == b'"' || c == b'\'' {
                quote = c;
            } else if c == b'[' {
                sq += 1;
            } else if c == b']' {
                sq = sq.saturating_sub(1);
            } else if sq == 0 && c.is_ascii_whitespace() {
                let prev = s[..i].trim_end().bytes().last();
                let next = s[i..].trim_start().bytes().next();
                let edge = |x: Option<u8>| {
                    matches!(x, None | Some(b'>' | b'+' | b'~' | b',' | b'(' | b')'))
                };
                if !edge(prev) && !edge(next) {
                    w.descendant = true;
                }
            }
            i += 1;
        }
        w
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
    Xpath(XPath),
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
    /// What the selectors here cost beyond a pass over the document: charged by the document's
    /// depth and fan-out before they run.
    heavy: Weight,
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
///
/// `fold_plain` is uBO's dialect: the regex takes the flag `i` only (`/^\/(.+)\/([i]?)$/`). The
/// AdGuard dialect (`:contains()`) keeps the `i` and `s` flags it always took.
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
            if i > 0
                && a[i + 1..]
                    .chars()
                    .all(|c| c == 'i' || (!fold_plain && c == 's'))
            {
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
        Self::compile_with(raw, false, 0)
    }

    fn compile_with(raw: &str, nested: bool, level: usize) -> Result<Self, RuleError> {
        // The compiler recurses into `:if()` / `:not()` / `:has()`: bound the nesting by what a
        // rule can reasonably hold, so no rule text can exhaust the stack.
        if level > MAX_NESTING || paren_depth(raw) > MAX_NESTING * 2 {
            return bad("the selector nests too deeply");
        }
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
            heavy: Weight::of(raw),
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
                Piece::Op(name, arg) => prog.tasks.push(compile_op(&name, &arg, level)?),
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
        let mut prog = Self::compile_with(css_text, false, 0)?;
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

    /// Does evaluating this need the per-document [`Index`] (text of elements, document order)?
    fn needs_index(&self) -> bool {
        self.tasks.iter().any(|t| match t {
            Task::Xpath(_) | Task::HasText(_) | Task::MinTextLength(_) => true,
            Task::If(p) | Task::IfNot(p) => p.needs_index(),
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

fn compile_op(name: &str, arg: &str, level: usize) -> Result<Task, RuleError> {
    let a = arg.trim();
    Ok(match name {
        "has-text" => Task::HasText(text_needle(a, true)?),
        "if" | "has" => {
            let p = Program::compile_with(a.trim_start_matches(":scope").trim_start(), true, level + 1)?;
            Task::If(Box::new(p))
        }
        "if-not" | "not" => Task::IfNot(Box::new(Program::compile_with(a, true, level + 1)?)),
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
            match XPath::compile(&x) {
                Ok(p) => Task::Xpath(p),
                Err(e) => match e.strip_prefix(crate::xpath::UNSUPPORTED) {
                    Some(why) => {
                        return Err(RuleError::Unsupported(format!(":xpath(): {why}")));
                    }
                    None => return bad(format!("bad XPath `{x}`: {e}")),
                },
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

/// A hasher for node ids: they are small sequential integers made by the tree itself, so a
/// multiplication spreads them well and nothing an attacker writes reaches it.
#[derive(Default)]
pub(crate) struct IdHasher(u64);

impl Hasher for IdHasher {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = (self.0 ^ u64::from(b)).wrapping_mul(0x100_0000_01b3);
        }
    }
    fn write_usize(&mut self, n: usize) {
        self.0 = (n as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    }
}

pub(crate) type NodeMap<V> = HashMap<NodeId, V, BuildHasherDefault<IdHasher>>;
pub(crate) type NodeSet = std::collections::HashSet<NodeId, BuildHasherDefault<IdHasher>>;

// ---- the document --------------------------------------------------------------------------

use std::cell::{Cell, RefCell};

use html5ever::tendril::{StrTendril, TendrilSink};
use html5ever::tree_builder::{ElementFlags, NodeOrText, QuirksMode, TreeSink};
use html5ever::{Attribute, QualName};
use scraper::html::HtmlTreeSink;

/// Bytes handed to the HTML parser at a time. The parser cannot be interrupted inside a call, so
/// this is the most it does between two looks at the clock and the tree's depth.
const PARSE_CHUNK: usize = 4096;

/// A tree sink that builds the usual tree and watches its shape: it notes when the nesting or the
/// node count passes the limits, so the caller can stop feeding the parser. The depth it tracks is
/// the depth at which a node was appended (a subtree moved later by the parser keeps its old
/// estimate); the exact depth is measured on the finished tree.
struct Guard {
    inner: HtmlTreeSink,
    depth: RefCell<NodeMap<u32>>,
    nodes: Cell<usize>,
    over: Cell<Option<Skip>>,
    max_depth: u32,
    max_nodes: usize,
}

impl Guard {
    fn new(l: &Limits) -> Self {
        Guard {
            inner: HtmlTreeSink::new(Html::new_document()),
            depth: RefCell::new(NodeMap::default()),
            nodes: Cell::new(0),
            over: Cell::new(None),
            max_depth: l.max_depth.min(u32::MAX as usize) as u32,
            max_nodes: l.max_nodes,
        }
    }

    fn born(&self) {
        let n = self.nodes.get() + 1;
        self.nodes.set(n);
        if n > self.max_nodes {
            self.over.set(Some(Skip::TooLarge));
        }
    }

    fn depth_of(&self, id: &NodeId) -> u32 {
        self.depth.borrow().get(id).copied().unwrap_or(0)
    }

    fn placed(&self, child: &NodeOrText<NodeId>, d: u32) {
        match child {
            NodeOrText::AppendNode(id) => {
                self.depth.borrow_mut().insert(*id, d);
                if d > self.max_depth && self.over.get().is_none() {
                    self.over.set(Some(Skip::TooDeep));
                }
            }
            NodeOrText::AppendText(_) => self.born(),
        }
    }
}

impl TreeSink for Guard {
    type Output = Html;
    type Handle = NodeId;
    type ElemName<'a> = std::cell::Ref<'a, QualName>;

    fn finish(self) -> Html {
        self.inner.finish()
    }
    fn parse_error(&self, msg: std::borrow::Cow<'static, str>) {
        self.inner.parse_error(msg)
    }
    fn set_quirks_mode(&self, mode: QuirksMode) {
        self.inner.set_quirks_mode(mode)
    }
    fn get_document(&self) -> NodeId {
        self.inner.get_document()
    }
    fn same_node(&self, x: &NodeId, y: &NodeId) -> bool {
        x == y
    }
    fn elem_name<'a>(&'a self, target: &'a NodeId) -> Self::ElemName<'a> {
        self.inner.elem_name(target)
    }
    fn create_element(&self, name: QualName, attrs: Vec<Attribute>, flags: ElementFlags) -> NodeId {
        self.born();
        self.inner.create_element(name, attrs, flags)
    }
    fn create_comment(&self, text: StrTendril) -> NodeId {
        self.born();
        self.inner.create_comment(text)
    }
    fn create_pi(&self, target: StrTendril, data: StrTendril) -> NodeId {
        self.born();
        self.inner.create_pi(target, data)
    }
    fn append_doctype_to_document(&self, n: StrTendril, p: StrTendril, s: StrTendril) {
        self.inner.append_doctype_to_document(n, p, s)
    }
    fn append(&self, parent: &NodeId, child: NodeOrText<NodeId>) {
        let d = self.depth_of(parent) + 1;
        self.placed(&child, d);
        self.inner.append(parent, child)
    }
    fn append_before_sibling(&self, sibling: &NodeId, new_node: NodeOrText<NodeId>) {
        let d = self.depth_of(sibling);
        self.placed(&new_node, d);
        self.inner.append_before_sibling(sibling, new_node)
    }
    fn append_based_on_parent_node(
        &self,
        element: &NodeId,
        prev_element: &NodeId,
        child: NodeOrText<NodeId>,
    ) {
        let has_parent = self
            .inner
            .0
            .borrow()
            .tree
            .get(*element)
            .is_some_and(|n| n.parent().is_some());
        if has_parent {
            self.append_before_sibling(element, child)
        } else {
            self.append(prev_element, child)
        }
    }
    fn get_template_contents(&self, target: &NodeId) -> NodeId {
        self.inner.get_template_contents(target)
    }
    fn add_attrs_if_missing(&self, target: &NodeId, attrs: Vec<Attribute>) {
        self.inner.add_attrs_if_missing(target, attrs)
    }
    fn remove_from_parent(&self, target: &NodeId) {
        self.inner.remove_from_parent(target)
    }
    fn reparent_children(&self, node: &NodeId, new_parent: &NodeId) {
        self.inner.reparent_children(node, new_parent)
    }
    fn mark_script_already_started(&self, _node: &NodeId) {}
}

/// Parse `doc` in `PARSE_CHUNK` pieces, giving up between pieces when the tree has grown past the
/// limits or the allowance is gone. The worst case is therefore bounded by one piece of input.
fn parse(doc: &str, lim: &Limits, m: &mut Meter) -> Result<Html, Skip> {
    let mut parser = html5ever::driver::parse_document(Guard::new(lim), Default::default());
    let mut i = 0;
    while i < doc.len() {
        let mut j = (i + PARSE_CHUNK).min(doc.len());
        while !doc.is_char_boundary(j) {
            j += 1;
        }
        parser.process(StrTendril::from_slice(&doc[i..j]));
        if let Some(s) = parser.tokenizer.sink.sink.over.get() {
            return Err(s);
        }
        m.charge(((j - i) / 4) as u64);
        if !m.poll() {
            return m.check().map(|_| Html::new_document());
        }
        i = j;
    }
    Ok(parser.finish())
}

/// What the finished tree looks like (measured once; removals only make it smaller).
#[derive(Debug, Default, Clone, Copy)]
struct Shape {
    nodes: usize,
    max_depth: usize,
    /// Sum of the depths of all elements: what a `:has()` pass over every element costs.
    sum_depth: u64,
    /// Sum over parents of the squared child count: what a sibling-combinator pass costs.
    sum_fanout2: u64,
    max_fanout: usize,
}

impl Shape {
    fn measure(tree: &ego_tree::Tree<Node>, lim: &Limits, m: &mut Meter) -> Result<Shape, Skip> {
        use ego_tree::iter::Edge;
        let mut s = Shape::default();
        let mut depth = 0usize;
        for edge in tree.root().traverse() {
            match edge {
                Edge::Open(n) => {
                    s.nodes += 1;
                    depth += 1;
                    if depth > lim.max_depth + 1 {
                        return Err(Skip::TooDeep);
                    }
                    if n.value().is_element() {
                        s.max_depth = s.max_depth.max(depth - 1);
                        s.sum_depth += (depth - 1) as u64;
                        let f = n.children().count();
                        s.max_fanout = s.max_fanout.max(f);
                        s.sum_fanout2 += (f as u64) * (f as u64);
                    }
                    if s.nodes.is_multiple_of(1024) && !m.charge(1024) {
                        return Err(Skip::TimedOut);
                    }
                }
                Edge::Close(_) => depth -= 1,
            }
        }
        Ok(s)
    }
}

#[derive(Clone, Copy)]
struct Info {
    ord: u32,
    s: u32,
    e: u32,
}

/// Per-document facts the operators read, built once (and again after a rule removed something):
/// the text of every element (one string, each element a range of it, so an element's text is a
/// slice and not a collection per candidate) and each node's place in document order.
pub(crate) struct Index {
    text: String,
    info: NodeMap<Info>,
}

impl Index {
    fn build(tree: &ego_tree::Tree<Node>, m: &mut Meter) -> Result<Index, Skip> {
        use ego_tree::iter::Edge;
        let mut text = String::new();
        let mut info: NodeMap<Info> = NodeMap::default();
        let mut starts: Vec<u32> = Vec::new();
        let mut skip: Option<NodeId> = None;
        let mut ord = 0u32;
        for edge in tree.root().traverse() {
            match edge {
                Edge::Open(n) => {
                    if skip.is_some() {
                        continue;
                    }
                    if matches!(n.value(), Node::Fragment | Node::Doctype(_)) {
                        skip = Some(n.id());
                        continue;
                    }
                    ord += 1;
                    if ord.is_multiple_of(1024) && !m.charge(1024) {
                        return Err(Skip::TimedOut);
                    }
                    match n.value() {
                        Node::Text(t) => {
                            info.insert(n.id(), Info { ord, s: 0, e: 0 });
                            text.push_str(t);
                        }
                        Node::Element(_) | Node::Document => starts.push(text.len() as u32),
                        _ => {
                            info.insert(n.id(), Info { ord, s: 0, e: 0 });
                        }
                    }
                    if matches!(n.value(), Node::Element(_) | Node::Document) {
                        info.insert(n.id(), Info { ord, s: 0, e: 0 });
                    }
                    if text.len() > u32::MAX as usize / 2 {
                        return Err(Skip::TooLarge);
                    }
                }
                Edge::Close(n) => {
                    if skip == Some(n.id()) {
                        skip = None;
                        continue;
                    }
                    if skip.is_none() && matches!(n.value(), Node::Element(_) | Node::Document) {
                        let s = starts.pop().unwrap_or(0);
                        if let Some(i) = info.get_mut(&n.id()) {
                            i.s = s;
                            i.e = text.len() as u32;
                        }
                    }
                }
            }
        }
        Ok(Index { text, info })
    }

    /// The text of the element `id` (all text nodes below it, in order).
    pub(crate) fn text_of(&self, id: NodeId) -> &str {
        self.info
            .get(&id)
            .and_then(|i| self.text.get(i.s as usize..i.e as usize))
            .unwrap_or("")
    }

    /// Position of `id` in document order.
    pub(crate) fn ord(&self, id: NodeId) -> u32 {
        self.info.get(&id).map_or(0, |i| i.ord)
    }
}

struct Doc {
    html: Html,
    shape: Shape,
    ix: Option<Index>,
}

// ---- evaluation --------------------------------------------------------------------------

/// How many steps of work a unit of selector cost (`:has()`, sibling combinators) is charged as.
const HEAVY_FACTOR: u64 = 8;

struct Cx<'h, 'x> {
    html: &'h Html,
    shape: &'h Shape,
    ix: Option<&'h Index>,
    m: &'x mut Meter,
    budget: &'x mut Budget,
}

impl<'h> Cx<'h, '_> {
    fn el(&self, id: NodeId) -> Option<ElementRef<'h>> {
        self.html.tree.get(id).and_then(ElementRef::wrap)
    }

    fn text(&self, e: ElementRef<'_>) -> &'h str {
        self.ix.map_or("", |i| i.text_of(e.id()))
    }

    /// Charge a selector pass over the subtree of `node` (the whole document when `None`).
    fn charge_pass(&mut self, node: Option<ElementRef<'_>>, heavy: Weight) -> bool {
        let size = match node {
            Some(n) => n.descendants().count() as u64,
            None => self.shape.nodes as u64,
        };
        // The selector matcher cannot be interrupted inside a match, so what it may cost is
        // charged first, generously (a step of work is about 10 ns; such a match costs several).
        let (sd, sf) = (self.shape.sum_depth, self.shape.sum_fanout2);
        let extra = match node {
            None => {
                let has = if heavy.depth { sd } else { 0 };
                let sib = if heavy.fanout { sf } else { 0 };
                HEAVY_FACTOR * has.max(sib) + if heavy.descendant { sd } else { 0 }
            }
            Some(_) => {
                let mut per = 0usize;
                if heavy.depth || heavy.descendant {
                    per = per.max(self.shape.max_depth);
                }
                if heavy.fanout {
                    per = per.max(self.shape.max_fanout);
                }
                if per == 0 {
                    0
                } else {
                    size * (1 + per as u64)
                }
            }
        };
        self.m.charge(size + extra)
    }
}

/// Is `s` at least `n` UTF-16 units long? (Never longer than its bytes, never shorter than a
/// third of them.)
fn utf16_at_least(s: &str, n: usize) -> bool {
    if s.len() < n {
        return false;
    }
    if s.len() / 3 >= n {
        return true;
    }
    s.encode_utf16().take(n).count() >= n
}

fn utf16_len(s: &str) -> usize {
    s.encode_utf16().count()
}

fn parent_el<'a>(e: ElementRef<'a>) -> Option<ElementRef<'a>> {
    e.parent().and_then(ElementRef::wrap)
}

/// The top-level elements of the document (`<html>`).
fn top_elements(html: &Html) -> impl Iterator<Item = ElementRef<'_>> {
    html.tree.root().children().filter_map(ElementRef::wrap)
}

impl Program {
    /// Candidate elements for `input` (`None`: the document).
    fn prime<'h>(&self, input: Option<ElementRef<'h>>, cx: &mut Cx<'h, '_>) -> Vec<ElementRef<'h>> {
        let html = cx.html;
        let Some(node) = input else {
            let Some(s) = &self.sel else {
                return Vec::new();
            };
            if !cx.charge_pass(None, self.heavy) {
                return Vec::new();
            }
            let mut out = Vec::new();
            for top in top_elements(html) {
                if s.matches(&top) {
                    out.push(top);
                }
                out.extend(top.select(s));
            }
            return out;
        };
        if let Some((s, down)) = &self.rel {
            return scoped(node, s, *down, self.heavy, cx);
        }
        match &self.sel {
            None => vec![node],
            Some(s) => {
                if !cx.charge_pass(Some(node), self.heavy) {
                    return Vec::new();
                }
                node.select(s).collect()
            }
        }
    }

    /// The nodes the program selects below `input`.
    fn exec_from<'h>(&self, input: Option<ElementRef<'h>>, cx: &mut Cx<'h, '_>) -> Vec<NodeId> {
        let mut nodes: Vec<NodeId> = self.prime(input, cx).into_iter().map(|e| e.id()).collect();
        self.run_tasks(&mut nodes, cx);
        nodes
    }

    fn run_tasks<'h>(&self, nodes: &mut Vec<NodeId>, cx: &mut Cx<'h, '_>) {
        for t in &self.tasks {
            if nodes.is_empty() || cx.m.is_stopped() {
                nodes.clear();
                return;
            }
            let mut out = Vec::new();
            for &id in nodes.iter() {
                if !cx.m.charge(1) {
                    nodes.clear();
                    return;
                }
                if let Some(e) = cx.el(id) {
                    transpose(t, e, self.heavy, cx, &mut out);
                }
            }
            // A node reached twice is one node (chains of descendant steps would multiply).
            let mut seen = NodeSet::with_capacity_and_hasher(out.len(), Default::default());
            out.retain(|id| seen.insert(*id));
            *nodes = out;
        }
    }

    fn test<'h>(&self, node: ElementRef<'h>, cx: &mut Cx<'h, '_>) -> bool {
        for cand in self.prime(Some(node), cx) {
            let mut cur = vec![cand.id()];
            self.run_tasks(&mut cur, cx);
            if !cur.is_empty() {
                return true;
            }
            if cx.m.is_stopped() {
                return false;
            }
        }
        false
    }
}

/// `node`'s relative selector (leading combinator or pseudo-class) as uBO's `qsa` reads it.
fn scoped<'h>(
    node: ElementRef<'h>,
    sel: &Selector,
    down: bool,
    heavy: Weight,
    cx: &mut Cx<'h, '_>,
) -> Vec<ElementRef<'h>> {
    let scope = Some(node);
    let base = if down { Some(node) } else { parent_el(node) };
    if !cx.charge_pass(base.or(Some(node)), heavy) {
        return Vec::new();
    }
    match base {
        Some(b) => b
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

fn transpose<'h>(
    t: &Task,
    node: ElementRef<'h>,
    heavy: Weight,
    cx: &mut Cx<'h, '_>,
    out: &mut Vec<NodeId>,
) {
    match t {
        Task::Spath(Spath::Descendants(s)) => {
            if cx.charge_pass(Some(node), heavy) {
                out.extend(node.select(s).map(|e| e.id()));
            }
        }
        Task::Spath(Spath::Scoped { sel, down }) => out.extend(
            scoped(node, sel, *down, heavy, cx)
                .into_iter()
                .map(|e| e.id()),
        ),
        Task::HasText(p) => {
            let text = cx.text(node);
            if cx.m.charge(1 + text.len() as u64 / 64)
                && p.matches_with(text, cx.budget).unwrap_or(false)
            {
                out.push(node.id());
            }
        }
        Task::Content(p) => {
            if cx.charge_pass(Some(node), Weight::default()) {
                let html = node.inner_html();
                if cx.m.charge(html.len() as u64 / 16)
                    && p.matches_with(&html, cx.budget).unwrap_or(false)
                {
                    out.push(node.id());
                }
            }
        }
        Task::Len { min, max } => {
            if cx.charge_pass(Some(node), Weight::default()) {
                let html = node.inner_html();
                let n = utf16_len(&html);
                if cx.m.charge(html.len() as u64 / 16) && n >= *min && n <= *max {
                    out.push(node.id());
                }
            }
        }
        Task::If(p) => {
            if p.test(node, cx) {
                out.push(node.id());
            }
        }
        Task::IfNot(p) => {
            if !p.test(node, cx) && !cx.m.is_stopped() {
                out.push(node.id());
            }
        }
        Task::MinTextLength(n) => {
            let text = cx.text(node);
            if cx.m.charge(1 + text.len() as u64 / 64) && utf16_at_least(text, *n) {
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
                if !cx.m.charge(1) {
                    return;
                }
                if s.matches(&e) {
                    out.push(e.id());
                    return;
                }
                cur = parent_el(e);
            }
        }
        Task::Xpath(x) => {
            if let Some(ix) = cx.ix {
                out.extend(x.select_elements(&cx.html.tree, ix, node.id(), cx.m));
            }
        }
        Task::Template(s) => {
            if node.value().name() == "template" && cx.charge_pass(Some(node), Weight::default()) {
                out.extend(node.select(s).map(|e| e.id()));
            }
        }
        Task::Parents { tags, level } => {
            let mut cur = parent_el(node);
            for _ in 0..*level {
                let Some(p) = cur else { return };
                if !cx.m.charge(1) {
                    return;
                }
                if tags.iter().any(|t| t == p.value().name()) {
                    out.push(p.id());
                    return;
                }
                cur = parent_el(p);
            }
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
///
/// Every step is metered against `lim`; when the allowance, the deadline, the tree depth or the
/// node count is exceeded the document is left alone (`Err`) and nothing is returned. It never
/// panics and never recurses on the document, so a hostile page cannot take the process down.
pub fn apply(
    doc: &str,
    rules: &[&HtmlRemoval],
    budget: &mut Budget,
    lim: &Limits,
) -> Result<Applied, Skip> {
    let mut m = Meter::new(lim);
    let html = parse(doc, lim, &mut m)?;
    let shape = Shape::measure(&html.tree, lim, &mut m)?;
    let mut d = Doc {
        html,
        shape,
        ix: None,
    };
    let mut removed = vec![0usize; rules.len()];
    let mut any = false;
    let order: Vec<usize> = (0..rules.len())
        .filter(|&i| !rules[i].program.needs_document())
        .chain((0..rules.len()).filter(|&i| rules[i].program.needs_document()))
        .collect();
    for i in order {
        let prog = &rules[i].program;
        if prog.needs_index() && d.ix.is_none() {
            d.ix = Some(Index::build(&d.html.tree, &mut m)?);
        }
        let ids = {
            let mut cx = Cx {
                html: &d.html,
                shape: &d.shape,
                ix: d.ix.as_ref(),
                m: &mut m,
                budget,
            };
            prog.exec_from(None, &mut cx)
        };
        m.check()?;
        let root = d.html.tree.root().id();
        for id in ids {
            // A node already gone with an ancestor is not counted twice.
            if !m.charge(d.shape.max_depth as u64 + 1) {
                return Err(m.check().err().unwrap_or(Skip::TimedOut));
            }
            let live = d.html.tree.get(id).is_some_and(|n| {
                n.value().is_element() && n.ancestors().last().is_some_and(|top| top.id() == root)
            });
            if live {
                if let Some(mut n) = d.html.tree.get_mut(id) {
                    n.detach();
                    removed[i] += 1;
                    any = true;
                    // What the index holds (text, order) is out of date.
                    d.ix = None;
                }
            }
        }
    }
    let html = if any {
        m.charge(d.shape.nodes as u64 / 4);
        m.check()?;
        Some(d.html.html())
    } else {
        None
    };
    m.check()?;
    Ok(Applied { html, removed })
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
        apply(
            doc,
            &refs,
            &mut Budget::new(),
            &Limits::within(std::time::Duration::from_secs(5)),
        )
        .unwrap()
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
        let a = apply(
            PAGE,
            &refs,
            &mut Budget::new(),
            &Limits::within(std::time::Duration::from_secs(5)),
        )
        .unwrap();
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

    #[test]
    fn generic_filters_that_need_the_document_are_unsupported() {
        let why = |raw: &str| match parse_rule(&ExtRule::new(ExtKind::Other, raw)) {
            Err(RuleError::Unsupported(w)) if w.contains("generic") => Some(w),
            _ => None,
        };
        // Needs the document and names no site: refused, with the precise reason.
        assert!(why("##^div:upward(1)").unwrap().contains("operator"));
        assert!(why("~a.test##^div:has(> p)").is_some());
        assert!(why("$$div[min-length=\"3\"]").unwrap().contains("markup"));
        assert!(why("$$div[tag-content=\"x\"]").unwrap().contains("markup"));
        assert!(why("$$script[tag-content=\"x\"][parent-elements=\"td\"]")
            .unwrap()
            .contains("parent-elements"));
        assert!(why("$$div:has(> p)[tag-content=\"x\"]")
            .unwrap()
            .contains("ancestors or siblings"));
        // The same with a site is taken, and so is every generic rule the element decides.
        for ok in [
            "a.test##^div:upward(1)",
            "a.test$$div[min-length=\"3\"]",
            "a.test$$script[tag-content=\"x\"][parent-elements=\"td\"]",
            "##^script:has-text(googletagmanager)",
            "$$script[tag-content=\"banner\"]",
            "$$script[wildcard=\"*ad*\"]",
            "$$script[min-length=\"3\"][max-length=\"900\"]",
            "$$script[data-src=\"banner\"]",
            "$$div[class*=\"ad\"]",
            "$$div:contains(sponsored)",
            "$$p:-abp-contains(advert)[class]",
        ] {
            let r = parse_rule(&ExtRule::new(ExtKind::Other, ok))
                .unwrap_or_else(|e| panic!("{ok}: {e:?}"));
            if let Action::HtmlRemove(h) = r.action {
                if r.dom.as_ref().is_some_and(|d| d.include.is_empty()) {
                    assert!(!h.needs_document, "{ok} must stream");
                }
            }
        }
    }

    #[test]
    fn the_namespace_axis_is_refused_when_the_rule_is_compiled() {
        let e = parse_rule(&ExtRule::new(
            ExtKind::Other,
            "x.test##^div:xpath(//namespace::*)",
        ));
        assert!(
            matches!(e, Err(RuleError::Unsupported(ref w)) if w.contains("namespace axis")),
            "{e:?}"
        );
        let e = parse_rule(&ExtRule::new(
            ExtKind::Other,
            "x.test##^div:xpath(//div[count(namespace::*) > 0])",
        ));
        assert!(matches!(e, Err(RuleError::Unsupported(_))), "{e:?}");
        // A namespace prefix and an unknown axis stay malformed.
        for bad in ["//svg:rect", "//sideways::div"] {
            let e = parse_rule(&ExtRule::new(
                ExtKind::Other,
                &format!("x.test##^div:xpath({bad})"),
            ));
            assert!(matches!(e, Err(RuleError::Invalid(_))), "{bad}: {e:?}");
        }
        // `namespace-uri()` is what a browser says for an HTML element.
        let out = run(
            "<body><div id=a>x</div><p>y</p>",
            &["x.test##^div:xpath(//p[namespace-uri()=\"http://www.w3.org/1999/xhtml\"])"],
        );
        assert!(!out.contains("<p>"), "{out}");
    }

    #[test]
    fn selector_weights_charge_what_each_combinator_costs() {
        let w = Weight::of;
        assert!(w("div div span").descendant && !w("div > span").descendant);
        assert!(!w("div + span").descendant && !w("a[title=\"x y\"]").descendant);
        assert!(!w("div:not(a, b) > i").descendant && w("div:not(a b)").descendant);
        let plus = w("p + i");
        assert!(!plus.fanout && !plus.depth && !plus.descendant);
        assert!(w("p ~ i").fanout && w("li:nth-child(2)").fanout && w("li:last-child").fanout);
        assert!(w("li:only-child").fanout && w("div:has(a)").depth && !w("div:has(a)").fanout);
    }

    #[test]
    fn regex_flags_follow_each_dialect() {
        // uBO: `/re/i` only; `/re/s` is the plain text "/re/s".
        let doc = "<html><body><p>/q/s</p><p>Q</p></body></html>";
        let out = run(doc, &["x.test##^p:has-text(/q/i)"]);
        assert!(!out.contains("/q/s") && !out.contains(">Q<"), "{out}");
        let out = run(doc, &["x.test##^p:has-text(/q/s)"]);
        assert!(!out.contains("/q/s") && out.contains(">Q<"), "{out}");
        // AdGuard `:contains()` keeps taking both.
        assert!(text_needle("/ab/is", false).is_ok_and(|p| matches!(p, TextPred::Regex(_))));
        assert!(text_needle("/ab/is", true).is_ok_and(|p| matches!(p, TextPred::ContainsFold(_))));
    }

    const XP: &str = "<html><body><div id=a class=ad-x><p>one</p><p>two</p><p>three</p></div><div id=b><span lang=en-US>x</span><a href=\"/go/now\">go</a><ul><li>1<li>2<li>3</ul></div><table><tr><td>cell</td></tr></table></body></html>";

    fn xp(x: &str) -> String {
        run(XP, &[&format!("x.test##^div:xpath({x})")])
    }

    #[test]
    fn xpath_selects_as_xpath_1_0_does() {
        // Each rule's context is every `div`; what the path selects is removed.
        assert!(!xp("//p[2]").contains("two") && xp("//p[2]").contains("one"));
        assert!(!xp("//p[last()]").contains("three") && xp("//p[last()]").contains("two"));
        assert!(
            !xp("//li[position()>1]").contains("<li>2")
                && xp("//li[position()>1]").contains("<li>1")
        );
        assert!(!xp("//*[starts-with(@class,'ad')]").contains("one"));
        assert!(!xp("//a[contains(@href,'/go/')]/..").contains("go"));
        assert!(!xp("//td/ancestor::table").contains("cell"));
        assert!(!xp("//span[@lang='en-US']/following-sibling::a").contains(">go<"));
        assert!(!xp("//div[not(p)]").contains("go") && xp("//div[not(p)]").contains("one"));
        assert!(!xp("//p[normalize-space(.)='two' or .='one']").contains("one"));
        assert!(
            !xp("//i | //table | //a").contains("cell") && !xp("//table | //a").contains(">go<")
        );
        assert!(!xp("//div[count(p)=3]").contains("one") && xp("//div[count(p)=3]").contains("go"));
        assert!(
            !xp("//DIV[@ID='b']").contains("go"),
            "names fold case, as in an HTML document"
        );
        assert!(
            !xp("//p[string-length()>3]").contains("three")
                && xp("//p[string-length()>3]").contains("two")
        );
        assert!(!xp("//*[@id='b']/ul/li[3]/preceding::p[1]").contains("three"));
        // Not elements, not node-sets, bad types: nothing is selected.
        for none in ["//text()", "count(//p)", "'x'", "//p/@id", "count('x')"] {
            assert_eq!(xp(none), XP, "{none}");
        }
        // Relative to the context node (each div).
        assert!(!xp("p[2]").contains("two") && xp("./p[2]").contains("one"));
    }

    #[test]
    fn xpath_that_is_not_valid_is_rejected_when_the_rule_is_read() {
        for bad in [
            "//[",
            "//p[",
            "ns:p",
            "//p[unknown()]",
            "count()",
            "//p)",
            "$v",
            "//p[1",
        ] {
            let e = parse_rule(&ExtRule::new(
                ExtKind::Other,
                &format!("x.test##^div:xpath({bad})"),
            ));
            assert!(matches!(e, Err(RuleError::Invalid(_))), "{bad}: {e:?}");
        }
    }

    #[test]
    fn element_text_is_a_slice_of_one_string_built_once() {
        let html = Html::parse_document(
            "<html><body><div id=o><div id=i>ab<b>cd</b></div>ef</div></body></html>",
        );
        let lim = Limits::within(std::time::Duration::from_secs(5));
        let mut m = Meter::new(&lim);
        let ix = Index::build(&html.tree, &mut m).unwrap();
        let id = |q: &str| {
            html.select(&Selector::parse(q).unwrap())
                .next()
                .unwrap()
                .id()
        };
        let (outer, inner) = (ix.text_of(id("#o")), ix.text_of(id("#i")));
        assert_eq!((outer, inner), ("abcdef", "abcd"));
        // Both are windows on the same allocation: nothing is collected per element.
        assert_eq!(outer.as_ptr(), inner.as_ptr());
        assert!(ix.ord(id("#o")) < ix.ord(id("#i")));
    }
}
