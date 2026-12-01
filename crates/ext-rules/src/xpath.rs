//! XPath 1.0 over the parsed document, for `:xpath()` in HTML filters.
//!
//! uBO hands the expression to the browser's `document.evaluate`; this is an XPath 1.0
//! implementation of the same language over the tree html5ever built, written so that a hostile
//! page cannot hurt the proxy:
//!
//! - **no recursion on the document.** Every axis walks the tree with loops; the only recursion is
//!   over the expression, whose size and nesting are capped when it is compiled ([`MAX_NODES`],
//!   [`MAX_NESTING`]), so the stack use does not depend on the page.
//! - **no copy of the tree.** It reads the scraper tree and the per-document [`Index`] (string
//!   values and document order), both built once per document, not per rule.
//! - **metered.** Every node an axis visits and every predicate evaluation is charged to the
//!   [`Meter`]; a rule that runs away (`//*//*//*`) is cut off by the deadline.
//!
//! What is left out: namespaces (a prefixed name is a compile error, as in a browser with no
//! resolver), variables, and the `namespace` axis (refused when the rule is compiled). Name tests compare ASCII case
//! insensitively, as an HTML document does.

use std::borrow::Cow;

use ego_tree::{NodeId, NodeRef, Tree};
use scraper::Node;

use crate::htmlfilter::Index;
use crate::meter::Meter;

/// Most expression nodes a compiled expression may have (also bounds the AST depth).
const MAX_NODES: usize = 300;
/// Deepest nesting of parentheses and predicates.
const MAX_NESTING: usize = 24;
/// Longest string an expression may build (`concat()` of the document's text, many times over).
const MAX_STRING: usize = 8 << 20;
/// Marks a compile error as "not supported" rather than "malformed" (see [`XPath::compile`]).
pub(crate) const UNSUPPORTED: char = '\u{1}';

#[derive(Debug, Clone, Copy, PartialEq)]
enum Axis {
    Child,
    Descendant,
    DescendantOrSelf,
    Parent,
    Ancestor,
    AncestorOrSelf,
    FollowingSibling,
    PrecedingSibling,
    Following,
    Preceding,
    Attribute,
    This,
}

impl Axis {
    fn reverse(self) -> bool {
        matches!(
            self,
            Axis::Parent
                | Axis::Ancestor
                | Axis::AncestorOrSelf
                | Axis::PrecedingSibling
                | Axis::Preceding
        )
    }
}

#[derive(Debug, Clone)]
enum Test {
    /// A name (lower-cased).
    Name(String),
    /// `*`
    Any,
    /// `node()`
    Node,
    Text,
    Comment,
    Pi(Option<String>),
}

#[derive(Debug, Clone)]
struct Step {
    axis: Axis,
    test: Test,
    preds: Vec<Expr>,
}

#[derive(Debug, Clone)]
enum Start {
    Root,
    Context,
    Expr(Box<Expr>),
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Cmp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Ar {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
}

#[derive(Debug, Clone)]
enum Expr {
    Num(f64),
    Str(String),
    Or(Box<Expr>, Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    Cmp(Cmp, Box<Expr>, Box<Expr>),
    Arith(Ar, Box<Expr>, Box<Expr>),
    Neg(Box<Expr>),
    Union(Box<Expr>, Box<Expr>),
    Path(Start, Vec<Step>),
    Filter(Box<Expr>, Vec<Expr>),
    Call(&'static str, Vec<Expr>),
}

/// A compiled XPath 1.0 expression.
#[derive(Debug, Clone)]
pub(crate) struct XPath {
    expr: Expr,
}

// ---- lexing ------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Num(f64),
    Lit(String),
    Name(String),
    /// `*` as a name test (a multiplication is [`Tok::Mul`]).
    Star,
    Mul,
    OpName(&'static str),
    Slash,
    DSlash,
    Pipe,
    Plus,
    Minus,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    LParen,
    RParen,
    LBracket,
    RBracket,
    Comma,
    At,
    DColon,
    Dot,
    DDot,
}

fn is_name_start(c: char) -> bool {
    c.is_alphabetic() || c == '_'
}
fn is_name_char(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '_' | '-' | '.') || (c as u32) > 0x7f
}

fn lex(src: &str) -> Result<Vec<Tok>, String> {
    let cs: Vec<char> = src.chars().collect();
    let mut out: Vec<Tok> = Vec::new();
    let mut i = 0;
    while i < cs.len() {
        let c = cs[i];
        if matches!(c, ' ' | '\t' | '\r' | '\n') {
            i += 1;
            continue;
        }
        // After these tokens a `*` or a name is an operator (XPath 1.0, 3.7).
        let operand_before = !matches!(
            out.last(),
            None | Some(
                Tok::At
                    | Tok::DColon
                    | Tok::LParen
                    | Tok::LBracket
                    | Tok::Comma
                    | Tok::OpName(_)
                    | Tok::Mul
                    | Tok::Slash
                    | Tok::DSlash
                    | Tok::Pipe
                    | Tok::Plus
                    | Tok::Minus
                    | Tok::Eq
                    | Tok::Ne
                    | Tok::Lt
                    | Tok::Le
                    | Tok::Gt
                    | Tok::Ge
            )
        );
        match c {
            '(' => out.push(Tok::LParen),
            ')' => out.push(Tok::RParen),
            '[' => out.push(Tok::LBracket),
            ']' => out.push(Tok::RBracket),
            ',' => out.push(Tok::Comma),
            '@' => out.push(Tok::At),
            '|' => out.push(Tok::Pipe),
            '+' => out.push(Tok::Plus),
            '-' => out.push(Tok::Minus),
            '=' => out.push(Tok::Eq),
            '!' if cs.get(i + 1) == Some(&'=') => {
                out.push(Tok::Ne);
                i += 1;
            }
            '<' if cs.get(i + 1) == Some(&'=') => {
                out.push(Tok::Le);
                i += 1;
            }
            '<' => out.push(Tok::Lt),
            '>' if cs.get(i + 1) == Some(&'=') => {
                out.push(Tok::Ge);
                i += 1;
            }
            '>' => out.push(Tok::Gt),
            '/' if cs.get(i + 1) == Some(&'/') => {
                out.push(Tok::DSlash);
                i += 1;
            }
            '/' => out.push(Tok::Slash),
            ':' if cs.get(i + 1) == Some(&':') => {
                out.push(Tok::DColon);
                i += 1;
            }
            ':' => return Err("a namespace prefix is not supported".into()),
            '*' => out.push(if operand_before { Tok::Mul } else { Tok::Star }),
            '.' if cs.get(i + 1) == Some(&'.') => {
                out.push(Tok::DDot);
                i += 1;
            }
            '.' if !cs.get(i + 1).is_some_and(|d| d.is_ascii_digit()) => out.push(Tok::Dot),
            '"' | '\'' => {
                let mut j = i + 1;
                while j < cs.len() && cs[j] != c {
                    j += 1;
                }
                if j >= cs.len() {
                    return Err("unterminated string".into());
                }
                out.push(Tok::Lit(cs[i + 1..j].iter().collect()));
                i = j;
            }
            d if d.is_ascii_digit() || d == '.' => {
                let mut j = i;
                while j < cs.len() && cs[j].is_ascii_digit() {
                    j += 1;
                }
                if cs.get(j) == Some(&'.') {
                    j += 1;
                    while j < cs.len() && cs[j].is_ascii_digit() {
                        j += 1;
                    }
                }
                let s: String = cs[i..j].iter().collect();
                out.push(Tok::Num(s.parse().map_err(|_| "bad number".to_string())?));
                i = j - 1;
            }
            n if is_name_start(n) => {
                let mut j = i;
                while j < cs.len() && is_name_char(cs[j]) {
                    j += 1;
                }
                let name: String = cs[i..j].iter().collect();
                if cs.get(j) == Some(&':') && cs.get(j + 1) != Some(&':') {
                    return Err("a namespace prefix is not supported".into());
                }
                i = j - 1;
                if operand_before {
                    match name.as_str() {
                        "and" => out.push(Tok::OpName("and")),
                        "or" => out.push(Tok::OpName("or")),
                        "mod" => out.push(Tok::OpName("mod")),
                        "div" => out.push(Tok::OpName("div")),
                        _ => return Err(format!("unexpected name `{name}`")),
                    }
                } else {
                    out.push(Tok::Name(name));
                }
            }
            other => return Err(format!("unexpected character `{other}`")),
        }
        i += 1;
    }
    Ok(out)
}

// ---- parsing -----------------------------------------------------------------------------

/// `(name, fewest arguments, most arguments)`
const FUNCS: &[(&str, usize, usize)] = &[
    ("last", 0, 0),
    ("position", 0, 0),
    ("count", 1, 1),
    ("id", 1, 1),
    ("local-name", 0, 1),
    ("namespace-uri", 0, 1),
    ("name", 0, 1),
    ("string", 0, 1),
    ("concat", 2, usize::MAX),
    ("starts-with", 2, 2),
    ("contains", 2, 2),
    ("substring-before", 2, 2),
    ("substring-after", 2, 2),
    ("substring", 2, 3),
    ("string-length", 0, 1),
    ("normalize-space", 0, 1),
    ("translate", 3, 3),
    ("boolean", 1, 1),
    ("not", 1, 1),
    ("true", 0, 0),
    ("false", 0, 0),
    ("lang", 1, 1),
    ("number", 0, 1),
    ("sum", 1, 1),
    ("floor", 1, 1),
    ("ceiling", 1, 1),
    ("round", 1, 1),
];

struct Parser {
    toks: Vec<Tok>,
    i: usize,
    nodes: usize,
    nesting: usize,
}

type P<T> = Result<T, String>;

impl Parser {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.i)
    }
    fn peek_at(&self, n: usize) -> Option<&Tok> {
        self.toks.get(self.i + n)
    }
    fn bump(&mut self) -> Option<Tok> {
        let t = self.toks.get(self.i).cloned();
        self.i += 1;
        t
    }
    fn eat(&mut self, t: &Tok) -> bool {
        if self.peek() == Some(t) {
            self.i += 1;
            true
        } else {
            false
        }
    }
    fn expect(&mut self, t: Tok) -> P<()> {
        if self.eat(&t) {
            Ok(())
        } else {
            Err(format!("expected {t:?}"))
        }
    }
    fn count(&mut self) -> P<()> {
        self.nodes += 1;
        if self.nodes > MAX_NODES {
            return Err("the expression is too long".into());
        }
        Ok(())
    }
    fn enter(&mut self) -> P<()> {
        self.nesting += 1;
        if self.nesting > MAX_NESTING {
            return Err("the expression nests too deeply".into());
        }
        Ok(())
    }

    fn expr(&mut self) -> P<Expr> {
        self.enter()?;
        let mut l = self.and()?;
        while self.eat(&Tok::OpName("or")) {
            let r = self.and()?;
            self.count()?;
            l = Expr::Or(Box::new(l), Box::new(r));
        }
        self.nesting -= 1;
        Ok(l)
    }
    fn and(&mut self) -> P<Expr> {
        let mut l = self.equality()?;
        while self.eat(&Tok::OpName("and")) {
            let r = self.equality()?;
            self.count()?;
            l = Expr::And(Box::new(l), Box::new(r));
        }
        Ok(l)
    }
    fn equality(&mut self) -> P<Expr> {
        let mut l = self.relational()?;
        loop {
            let op = match self.peek() {
                Some(Tok::Eq) => Cmp::Eq,
                Some(Tok::Ne) => Cmp::Ne,
                _ => return Ok(l),
            };
            self.i += 1;
            let r = self.relational()?;
            self.count()?;
            l = Expr::Cmp(op, Box::new(l), Box::new(r));
        }
    }
    fn relational(&mut self) -> P<Expr> {
        let mut l = self.additive()?;
        loop {
            let op = match self.peek() {
                Some(Tok::Lt) => Cmp::Lt,
                Some(Tok::Le) => Cmp::Le,
                Some(Tok::Gt) => Cmp::Gt,
                Some(Tok::Ge) => Cmp::Ge,
                _ => return Ok(l),
            };
            self.i += 1;
            let r = self.additive()?;
            self.count()?;
            l = Expr::Cmp(op, Box::new(l), Box::new(r));
        }
    }
    fn additive(&mut self) -> P<Expr> {
        let mut l = self.multiplicative()?;
        loop {
            let op = match self.peek() {
                Some(Tok::Plus) => Ar::Add,
                Some(Tok::Minus) => Ar::Sub,
                _ => return Ok(l),
            };
            self.i += 1;
            let r = self.multiplicative()?;
            self.count()?;
            l = Expr::Arith(op, Box::new(l), Box::new(r));
        }
    }
    fn multiplicative(&mut self) -> P<Expr> {
        let mut l = self.unary()?;
        loop {
            let op = match self.peek() {
                Some(Tok::Mul) => Ar::Mul,
                Some(Tok::OpName("div")) => Ar::Div,
                Some(Tok::OpName("mod")) => Ar::Mod,
                _ => return Ok(l),
            };
            self.i += 1;
            let r = self.unary()?;
            self.count()?;
            l = Expr::Arith(op, Box::new(l), Box::new(r));
        }
    }
    fn unary(&mut self) -> P<Expr> {
        let mut negs = 0usize;
        while self.eat(&Tok::Minus) {
            negs += 1;
            self.count()?;
        }
        let mut e = self.union()?;
        for _ in 0..negs {
            e = Expr::Neg(Box::new(e));
        }
        Ok(e)
    }
    fn union(&mut self) -> P<Expr> {
        let mut l = self.path()?;
        while self.eat(&Tok::Pipe) {
            let r = self.path()?;
            self.count()?;
            l = Expr::Union(Box::new(l), Box::new(r));
        }
        Ok(l)
    }

    fn is_node_type(name: &str) -> bool {
        matches!(name, "node" | "text" | "comment" | "processing-instruction")
    }

    fn path(&mut self) -> P<Expr> {
        self.count()?;
        // A filter expression starts with a literal, a number, `(` or a function call.
        let filter = match self.peek() {
            Some(Tok::Lit(_) | Tok::Num(_) | Tok::LParen) => true,
            Some(Tok::Name(n)) => self.peek_at(1) == Some(&Tok::LParen) && !Self::is_node_type(n),
            _ => false,
        };
        if filter {
            let mut e = self.primary()?;
            let mut preds = Vec::new();
            while self.peek() == Some(&Tok::LBracket) {
                preds.push(self.predicate()?);
            }
            if !preds.is_empty() {
                e = Expr::Filter(Box::new(e), preds);
            }
            let mut steps = Vec::new();
            match self.peek() {
                Some(Tok::Slash) => {
                    self.i += 1;
                    self.rel_steps(&mut steps)?;
                }
                Some(Tok::DSlash) => {
                    self.i += 1;
                    steps.push(descendant_or_self());
                    self.rel_steps(&mut steps)?;
                }
                _ => return Ok(e),
            }
            return Ok(Expr::Path(Start::Expr(Box::new(e)), steps));
        }
        let mut steps = Vec::new();
        match self.peek() {
            Some(Tok::Slash) => {
                self.i += 1;
                // A bare `/` is the root; otherwise steps follow.
                if self.starts_step() {
                    self.rel_steps(&mut steps)?;
                }
                Ok(Expr::Path(Start::Root, steps))
            }
            Some(Tok::DSlash) => {
                self.i += 1;
                steps.push(descendant_or_self());
                self.rel_steps(&mut steps)?;
                Ok(Expr::Path(Start::Root, steps))
            }
            _ => {
                self.rel_steps(&mut steps)?;
                Ok(Expr::Path(Start::Context, steps))
            }
        }
    }

    fn starts_step(&self) -> bool {
        matches!(
            self.peek(),
            Some(Tok::Name(_) | Tok::Star | Tok::At | Tok::Dot | Tok::DDot)
        )
    }

    fn rel_steps(&mut self, steps: &mut Vec<Step>) -> P<()> {
        steps.push(self.step()?);
        loop {
            match self.peek() {
                Some(Tok::Slash) => {
                    self.i += 1;
                }
                Some(Tok::DSlash) => {
                    self.i += 1;
                    steps.push(descendant_or_self());
                }
                _ => return Ok(()),
            }
            steps.push(self.step()?);
        }
    }

    fn step(&mut self) -> P<Step> {
        self.count()?;
        if self.eat(&Tok::Dot) {
            return Ok(Step {
                axis: Axis::This,
                test: Test::Node,
                preds: vec![],
            });
        }
        if self.eat(&Tok::DDot) {
            return Ok(Step {
                axis: Axis::Parent,
                test: Test::Node,
                preds: vec![],
            });
        }
        let axis = if self.eat(&Tok::At) {
            Axis::Attribute
        } else if let (Some(Tok::Name(n)), Some(Tok::DColon)) = (self.peek(), self.peek_at(1)) {
            let a = match n.as_str() {
                "child" => Axis::Child,
                "descendant" => Axis::Descendant,
                "descendant-or-self" => Axis::DescendantOrSelf,
                "parent" => Axis::Parent,
                "ancestor" => Axis::Ancestor,
                "ancestor-or-self" => Axis::AncestorOrSelf,
                "following-sibling" => Axis::FollowingSibling,
                "preceding-sibling" => Axis::PrecedingSibling,
                "following" => Axis::Following,
                "preceding" => Axis::Preceding,
                "attribute" => Axis::Attribute,
                "self" => Axis::This,
                "namespace" => {
                    return Err(format!(
                        "{UNSUPPORTED}the namespace axis is not supported (an HTML document has no namespace nodes to select)"
                    ))
                }
                other => return Err(format!("unknown axis `{other}`")),
            };
            self.i += 2;
            a
        } else {
            Axis::Child
        };
        let test = match self.bump() {
            Some(Tok::Star) => Test::Any,
            Some(Tok::Name(n)) => {
                if self.peek() == Some(&Tok::LParen) && Self::is_node_type(&n) {
                    self.i += 1;
                    let t = match n.as_str() {
                        "node" => Test::Node,
                        "text" => Test::Text,
                        "comment" => Test::Comment,
                        _ => match self.peek() {
                            Some(Tok::Lit(l)) => {
                                let l = l.clone();
                                self.i += 1;
                                Test::Pi(Some(l))
                            }
                            _ => Test::Pi(None),
                        },
                    };
                    self.expect(Tok::RParen)?;
                    t
                } else {
                    Test::Name(n.to_ascii_lowercase())
                }
            }
            other => return Err(format!("expected a node test, found {other:?}")),
        };
        let mut preds = Vec::new();
        while self.peek() == Some(&Tok::LBracket) {
            preds.push(self.predicate()?);
        }
        Ok(Step { axis, test, preds })
    }

    fn predicate(&mut self) -> P<Expr> {
        self.expect(Tok::LBracket)?;
        let e = self.expr()?;
        self.expect(Tok::RBracket)?;
        Ok(e)
    }

    fn primary(&mut self) -> P<Expr> {
        self.count()?;
        match self.bump() {
            Some(Tok::Lit(s)) => Ok(Expr::Str(s)),
            Some(Tok::Num(n)) => Ok(Expr::Num(n)),
            Some(Tok::LParen) => {
                let e = self.expr()?;
                self.expect(Tok::RParen)?;
                Ok(e)
            }
            Some(Tok::Name(n)) => {
                self.expect(Tok::LParen)?;
                let Some(&(name, lo, hi)) = FUNCS.iter().find(|f| f.0 == n) else {
                    return Err(format!("unknown function `{n}`"));
                };
                let mut args = Vec::new();
                if !self.eat(&Tok::RParen) {
                    loop {
                        args.push(self.expr()?);
                        if self.eat(&Tok::Comma) {
                            continue;
                        }
                        self.expect(Tok::RParen)?;
                        break;
                    }
                }
                if args.len() < lo || args.len() > hi {
                    return Err(format!("wrong number of arguments to {name}()"));
                }
                Ok(Expr::Call(name, args))
            }
            other => Err(format!("unexpected {other:?}")),
        }
    }
}

fn descendant_or_self() -> Step {
    Step {
        axis: Axis::DescendantOrSelf,
        test: Test::Node,
        preds: vec![],
    }
}

impl XPath {
    /// Compile `src`; an error says what is wrong with it.
    pub(crate) fn compile(src: &str) -> Result<Self, String> {
        if src.trim().is_empty() {
            return Err("empty expression".into());
        }
        if src.len() > 4096 {
            return Err("the expression is too long".into());
        }
        let toks = lex(src)?;
        let mut p = Parser {
            toks,
            i: 0,
            nodes: 0,
            nesting: 0,
        };
        let expr = p.expr()?;
        if p.i < p.toks.len() {
            return Err(format!("unexpected {:?}", p.toks[p.i]));
        }
        Ok(XPath { expr })
    }

    /// The elements the expression selects with `ctx` as the context node, in document order
    /// (anything else it selects, and a result that is not a node-set, is dropped, as uBO does).
    /// Empty once the meter has stopped.
    pub(crate) fn select_elements(
        &self,
        tree: &Tree<Node>,
        ix: &Index,
        ctx: NodeId,
        m: &mut Meter,
    ) -> Vec<NodeId> {
        let mut ev = Ev { tree, ix, m };
        let c = Ctx {
            node: XN::N(ctx),
            pos: 1,
            size: 1,
        };
        match ev.eval(&self.expr, &c) {
            Ok(Val::Nodes(ns)) => ns
                .into_iter()
                .filter_map(|n| match n {
                    XN::N(id) if tree.get(id).is_some_and(|r| r.value().is_element()) => Some(id),
                    _ => None,
                })
                .collect(),
            _ => Vec::new(),
        }
    }
}

// ---- evaluation --------------------------------------------------------------------------

/// Hasher for [`XN`]: small integers from the tree itself.
#[derive(Default)]
struct XnHasher(u64);
impl std::hash::Hasher for XnHasher {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = (self.0 ^ u64::from(b)).wrapping_mul(0x100_0000_01b3);
        }
    }
    fn write_usize(&mut self, n: usize) {
        self.0 = (self.0 ^ n as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    }
    fn write_u32(&mut self, n: u32) {
        self.0 = (self.0 ^ u64::from(n)).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    }
}

/// A node of the XPath data model: a tree node, or the `idx`th attribute of an element.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum XN {
    N(NodeId),
    A(NodeId, u32),
}

#[derive(Debug, Clone)]
enum Val {
    Nodes(Vec<XN>),
    Str(String),
    Num(f64),
    Bool(bool),
}

/// Why evaluation ended early.
enum Stop {
    /// The meter said stop.
    Meter,
    /// A type error (`count("x")`, a path on a number): the expression selects nothing.
    Type,
}

type R<T> = Result<T, Stop>;

struct Ctx {
    node: XN,
    pos: usize,
    size: usize,
}

struct Ev<'a, 'm> {
    tree: &'a Tree<Node>,
    ix: &'a Index,
    m: &'m mut Meter,
}

fn is_xml_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n')
}

fn str_to_num(s: &str) -> f64 {
    let t = s.trim_matches(is_xml_space);
    let body = t.strip_prefix('-').unwrap_or(t);
    let ok = !body.is_empty()
        && body.chars().all(|c| c.is_ascii_digit() || c == '.')
        && body.matches('.').count() <= 1
        && body != ".";
    if ok {
        t.parse().unwrap_or(f64::NAN)
    } else {
        f64::NAN
    }
}

fn num_to_str(n: f64) -> String {
    if n.is_nan() {
        "NaN".into()
    } else if n.is_infinite() {
        if n > 0.0 { "Infinity" } else { "-Infinity" }.into()
    } else if n == 0.0 {
        "0".into()
    } else {
        format!("{n}")
    }
}

fn round(n: f64) -> f64 {
    if n.is_nan() || n.is_infinite() {
        n
    } else {
        (n + 0.5).floor()
    }
}

fn cmp_num(op: Cmp, a: f64, b: f64) -> bool {
    match op {
        Cmp::Eq => a == b,
        Cmp::Ne => a != b,
        Cmp::Lt => a < b,
        Cmp::Le => a <= b,
        Cmp::Gt => a > b,
        Cmp::Ge => a >= b,
    }
}

impl<'a, 'm> Ev<'a, 'm> {
    fn charge(&mut self, n: u64) -> R<()> {
        if self.m.charge(n) {
            Ok(())
        } else {
            Err(Stop::Meter)
        }
    }

    fn node(&self, id: NodeId) -> Option<NodeRef<'a, Node>> {
        self.tree.get(id)
    }

    /// The string-value of `n`, borrowed from the tree or the document's index (never copied).
    fn string_value(&self, n: XN) -> &'a str {
        let ix: &'a Index = self.ix;
        match n {
            XN::A(id, i) => self
                .node(id)
                .and_then(|r| match r.value() {
                    Node::Element(e) => e.attrs.get(i as usize).map(|(_, v)| &**v),
                    _ => None,
                })
                .unwrap_or(""),
            XN::N(id) => match self.node(id).map(|r| r.value()) {
                Some(Node::Text(t)) => &t.text,
                Some(Node::Comment(c)) => &c.comment,
                Some(Node::ProcessingInstruction(p)) => &p.data,
                Some(Node::Element(_) | Node::Document) => ix.text_of(id),
                _ => "",
            },
        }
    }

    /// [`Self::string_value`], charged by its length.
    fn string_value_charged(&mut self, n: XN) -> R<&'a str> {
        let s = self.string_value(n);
        self.charge(1 + s.len() as u64 / 16)?;
        Ok(s)
    }

    fn key(&self, n: XN) -> u64 {
        match n {
            XN::N(id) => (self.ix.ord(id) as u64) << 24,
            XN::A(id, i) => ((self.ix.ord(id) as u64) << 24) | (i as u64 + 1),
        }
    }

    fn sort_dedup(&self, mut v: Vec<XN>) -> Vec<XN> {
        v.sort_by_cached_key(|&n| self.key(n));
        v.dedup();
        v
    }

    // -- value conversions

    fn to_bool(&self, v: &Val) -> bool {
        match v {
            Val::Nodes(n) => !n.is_empty(),
            Val::Str(s) => !s.is_empty(),
            Val::Num(n) => !(*n == 0.0 || n.is_nan()),
            Val::Bool(b) => *b,
        }
    }
    fn to_str(&self, v: &Val) -> String {
        match v {
            Val::Nodes(n) => n
                .first()
                .map(|&x| self.string_value(x).to_string())
                .unwrap_or_default(),
            Val::Str(s) => s.clone(),
            Val::Num(n) => num_to_str(*n),
            Val::Bool(b) => if *b { "true" } else { "false" }.into(),
        }
    }
    /// A value as a string without copying a node's text: borrowed from the tree, or the value's
    /// own string moved out.
    fn val_cow(&self, v: Val) -> Cow<'a, str> {
        match v {
            Val::Nodes(n) => Cow::Borrowed(n.first().map_or("", |&x| self.string_value(x))),
            Val::Str(s) => Cow::Owned(s),
            other => Cow::Owned(self.to_str(&other)),
        }
    }
    fn to_num(&self, v: &Val) -> f64 {
        match v {
            Val::Nodes(_) | Val::Str(_) => str_to_num(&self.to_str(v)),
            Val::Num(n) => *n,
            Val::Bool(b) => f64::from(u8::from(*b)),
        }
    }

    fn compare(&mut self, op: Cmp, a: &Val, b: &Val) -> R<bool> {
        match (a, b) {
            (Val::Nodes(x), Val::Nodes(y)) => {
                // Slices of the tree: nothing is copied; each pair is charged by the shorter
                // string it compares (a number parse reads both).
                let mut ys: Vec<&str> = Vec::with_capacity(y.len());
                for &n in y {
                    ys.push(self.string_value_charged(n)?);
                }
                for &n in x {
                    let s = self.string_value_charged(n)?;
                    for t in &ys {
                        self.charge(1 + s.len().min(t.len()) as u64 / 16)?;
                        if self.cmp_str(op, s, t) {
                            return Ok(true);
                        }
                    }
                }
                Ok(false)
            }
            (Val::Nodes(x), other) | (other, Val::Nodes(x)) => {
                let flipped = matches!(b, Val::Nodes(_)) && !matches!(a, Val::Nodes(_));
                if let Val::Bool(bv) = other {
                    let nb = !x.is_empty();
                    let (l, r) = if flipped { (*bv, nb) } else { (nb, *bv) };
                    return Ok(cmp_num(op, f64::from(u8::from(l)), f64::from(u8::from(r))));
                }
                for &n in x {
                    let s = self.string_value_charged(n)?;
                    let hit = match other {
                        Val::Num(o) => {
                            let v = str_to_num(s);
                            if flipped {
                                cmp_num(op, *o, v)
                            } else {
                                cmp_num(op, v, *o)
                            }
                        }
                        Val::Str(o) => {
                            if flipped {
                                self.cmp_str(op, o, s)
                            } else {
                                self.cmp_str(op, s, o)
                            }
                        }
                        _ => false,
                    };
                    if hit {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            _ => {
                if matches!(op, Cmp::Eq | Cmp::Ne) {
                    if matches!(a, Val::Bool(_)) || matches!(b, Val::Bool(_)) {
                        let (l, r) = (self.to_bool(a), self.to_bool(b));
                        return Ok(if op == Cmp::Eq { l == r } else { l != r });
                    }
                    if matches!(a, Val::Num(_)) || matches!(b, Val::Num(_)) {
                        return Ok(cmp_num(op, self.to_num(a), self.to_num(b)));
                    }
                    let (l, r) = (self.to_str(a), self.to_str(b));
                    return Ok(if op == Cmp::Eq { l == r } else { l != r });
                }
                Ok(cmp_num(op, self.to_num(a), self.to_num(b)))
            }
        }
    }

    /// Two strings under `op`: equality as text, anything else as numbers.
    fn cmp_str(&self, op: Cmp, a: &str, b: &str) -> bool {
        match op {
            Cmp::Eq => a == b,
            Cmp::Ne => a != b,
            _ => cmp_num(op, str_to_num(a), str_to_num(b)),
        }
    }

    // -- expressions

    fn eval(&mut self, e: &Expr, c: &Ctx) -> R<Val> {
        self.charge(1)?;
        Ok(match e {
            Expr::Num(n) => Val::Num(*n),
            Expr::Str(s) => Val::Str(s.clone()),
            Expr::Or(a, b) => {
                let l = self.eval(a, c)?;
                if self.to_bool(&l) {
                    Val::Bool(true)
                } else {
                    let r = self.eval(b, c)?;
                    Val::Bool(self.to_bool(&r))
                }
            }
            Expr::And(a, b) => {
                let l = self.eval(a, c)?;
                if !self.to_bool(&l) {
                    Val::Bool(false)
                } else {
                    let r = self.eval(b, c)?;
                    Val::Bool(self.to_bool(&r))
                }
            }
            Expr::Cmp(op, a, b) => {
                let l = self.eval(a, c)?;
                let r = self.eval(b, c)?;
                Val::Bool(self.compare(*op, &l, &r)?)
            }
            Expr::Arith(op, a, b) => {
                let l = self.eval(a, c)?;
                let r = self.eval(b, c)?;
                let (x, y) = (self.to_num(&l), self.to_num(&r));
                Val::Num(match op {
                    Ar::Add => x + y,
                    Ar::Sub => x - y,
                    Ar::Mul => x * y,
                    Ar::Div => x / y,
                    Ar::Mod => x % y,
                })
            }
            Expr::Neg(a) => {
                let v = self.eval(a, c)?;
                Val::Num(-self.to_num(&v))
            }
            Expr::Union(a, b) => {
                let (Val::Nodes(mut x), Val::Nodes(y)) = (self.eval(a, c)?, self.eval(b, c)?)
                else {
                    return Err(Stop::Type);
                };
                self.charge((x.len() + y.len()) as u64)?;
                x.extend(y);
                Val::Nodes(self.sort_dedup(x))
            }
            Expr::Filter(inner, preds) => {
                let Val::Nodes(ns) = self.eval(inner, c)? else {
                    return Err(Stop::Type);
                };
                let mut cur = ns;
                for p in preds {
                    cur = self.filter(cur, p)?;
                }
                Val::Nodes(cur)
            }
            Expr::Path(start, steps) => self.path(start, steps, c)?,
            Expr::Call(name, args) => self.call(name, args, c)?,
        })
    }

    fn filter(&mut self, nodes: Vec<XN>, pred: &Expr) -> R<Vec<XN>> {
        let size = nodes.len();
        let mut out = Vec::new();
        for (i, n) in nodes.into_iter().enumerate() {
            let cx = Ctx {
                node: n,
                pos: i + 1,
                size,
            };
            let v = self.eval(pred, &cx)?;
            let keep = match v {
                Val::Num(x) => x == (i + 1) as f64,
                other => self.to_bool(&other),
            };
            if keep {
                out.push(n);
            }
        }
        Ok(out)
    }

    fn path(&mut self, start: &Start, steps: &[Step], c: &Ctx) -> R<Val> {
        let mut cur: Vec<XN> = match start {
            Start::Root => vec![XN::N(self.tree.root().id())],
            Start::Context => vec![c.node],
            Start::Expr(e) => match self.eval(e, c)? {
                Val::Nodes(n) => n,
                _ => return Err(Stop::Type),
            },
        };
        for s in steps {
            if cur.is_empty() {
                break;
            }
            let many = cur.len() > 1;
            let mut seen: std::collections::HashSet<XN, std::hash::BuildHasherDefault<XnHasher>> =
                Default::default();
            let mut next: Vec<XN> = Vec::new();
            for &ctx in &cur {
                let mut cands = self.axis(s.axis, ctx, &s.test)?;
                for p in &s.preds {
                    cands = self.filter(cands, p)?;
                }
                if s.axis.reverse() {
                    cands.reverse();
                }
                for n in cands {
                    if seen.insert(n) {
                        next.push(n);
                    }
                }
            }
            if many {
                self.charge(next.len() as u64)?;
                next = self.sort_dedup(next);
            }
            cur = next;
        }
        Ok(Val::Nodes(cur))
    }

    // -- axes

    fn matches(&self, n: XN, axis: Axis, t: &Test) -> bool {
        match n {
            XN::A(id, i) => {
                let name = self.node(id).and_then(|r| match r.value() {
                    Node::Element(e) => e.attrs.get(i as usize).map(|(k, _)| k.local.to_string()),
                    _ => None,
                });
                match t {
                    Test::Node => true,
                    Test::Any => axis == Axis::Attribute,
                    Test::Name(w) => name.is_some_and(|k| k.eq_ignore_ascii_case(w)),
                    _ => false,
                }
            }
            XN::N(id) => {
                let Some(r) = self.node(id) else { return false };
                match (t, r.value()) {
                    (Test::Node, _) => true,
                    // `*` and a name select elements (attributes on the attribute axis).
                    (Test::Any, Node::Element(_)) => axis != Axis::Attribute,
                    (Test::Name(w), Node::Element(e)) => {
                        axis != Axis::Attribute && (*e.name.local).eq_ignore_ascii_case(w)
                    }
                    (Test::Text, Node::Text(_)) => true,
                    (Test::Comment, Node::Comment(_)) => true,
                    (Test::Pi(want), Node::ProcessingInstruction(p)) => {
                        want.as_ref().is_none_or(|w| *w == *p.target)
                    }
                    _ => false,
                }
            }
        }
    }

    /// Is `n` a node XPath sees (not a doctype, not template content)?
    fn visible(n: NodeRef<'_, Node>) -> bool {
        !matches!(n.value(), Node::Doctype(_) | Node::Fragment)
    }

    /// Pre-order nodes of the subtree at `top` (the node itself if `with_top`), template content
    /// and doctypes left out.
    fn walk(
        &mut self,
        top: NodeRef<'a, Node>,
        with_top: bool,
        out: &mut Vec<NodeRef<'a, Node>>,
    ) -> R<()> {
        use ego_tree::iter::Edge;
        let mut skip: Option<NodeId> = None;
        let mut first = true;
        for edge in top.traverse() {
            match edge {
                Edge::Open(n) => {
                    if skip.is_some() {
                        continue;
                    }
                    if !Self::visible(n) {
                        skip = Some(n.id());
                        continue;
                    }
                    if first {
                        first = false;
                        if !with_top {
                            continue;
                        }
                    }
                    self.charge(1)?;
                    out.push(n);
                }
                Edge::Close(n) => {
                    if skip == Some(n.id()) {
                        skip = None;
                    }
                }
            }
        }
        Ok(())
    }

    fn axis(&mut self, axis: Axis, ctx: XN, t: &Test) -> R<Vec<XN>> {
        let mut out: Vec<XN> = Vec::new();
        let (id, attr) = match ctx {
            XN::N(id) => (id, false),
            XN::A(id, _) => (id, true),
        };
        let Some(node) = self.node(id) else {
            return Ok(out);
        };
        let push = |s: &Self, n: XN, out: &mut Vec<XN>| {
            if s.matches(n, axis, t) {
                out.push(n);
            }
        };
        match axis {
            Axis::This => push(self, ctx, &mut out),
            Axis::Attribute => {
                if let (false, Node::Element(e)) = (attr, node.value()) {
                    for i in 0..e.attrs.len() {
                        self.charge(1)?;
                        push(self, XN::A(id, i as u32), &mut out);
                    }
                }
            }
            Axis::Child => {
                if !attr {
                    for ch in node.children() {
                        self.charge(1)?;
                        if Self::visible(ch) {
                            push(self, XN::N(ch.id()), &mut out);
                        }
                    }
                }
            }
            Axis::Descendant | Axis::DescendantOrSelf => {
                if !attr {
                    let mut all = Vec::new();
                    self.walk(node, axis == Axis::DescendantOrSelf, &mut all)?;
                    for n in all {
                        push(self, XN::N(n.id()), &mut out);
                    }
                } else if axis == Axis::DescendantOrSelf {
                    push(self, ctx, &mut out);
                }
            }
            Axis::Parent => {
                // The parent of an attribute is its element.
                let p = if attr { Some(node) } else { node.parent() };
                if let Some(p) = p {
                    push(self, XN::N(p.id()), &mut out);
                }
            }
            Axis::Ancestor | Axis::AncestorOrSelf => {
                if axis == Axis::AncestorOrSelf {
                    push(self, ctx, &mut out);
                }
                let mut cur = if attr { Some(node) } else { node.parent() };
                while let Some(p) = cur {
                    self.charge(1)?;
                    push(self, XN::N(p.id()), &mut out);
                    cur = p.parent();
                }
            }
            Axis::FollowingSibling | Axis::PrecedingSibling => {
                if !attr {
                    let fwd = axis == Axis::FollowingSibling;
                    let mut cur = if fwd {
                        node.next_sibling()
                    } else {
                        node.prev_sibling()
                    };
                    while let Some(s) = cur {
                        self.charge(1)?;
                        if Self::visible(s) {
                            push(self, XN::N(s.id()), &mut out);
                        }
                        cur = if fwd {
                            s.next_sibling()
                        } else {
                            s.prev_sibling()
                        };
                    }
                }
            }
            Axis::Following => {
                // After the node's subtree (an attribute's element's subtree comes after it too).
                let mut cur = Some(node);
                while let Some(a) = cur {
                    let mut sib = a.next_sibling();
                    while let Some(s) = sib {
                        self.charge(1)?;
                        if Self::visible(s) {
                            let mut all = Vec::new();
                            self.walk(s, true, &mut all)?;
                            for n in all {
                                push(self, XN::N(n.id()), &mut out);
                            }
                        }
                        sib = s.next_sibling();
                    }
                    cur = a.parent();
                }
                if attr {
                    // The element's own children follow its attributes.
                    let mut all = Vec::new();
                    self.walk(node, false, &mut all)?;
                    let mut kids = Vec::new();
                    for n in all {
                        push(self, XN::N(n.id()), &mut kids);
                    }
                    kids.append(&mut out);
                    out = kids;
                }
            }
            Axis::Preceding => {
                // Proximity order: nearest first (reverse document order), ancestors excluded.
                let mut cur = Some(node);
                while let Some(a) = cur {
                    let mut sib = a.prev_sibling();
                    while let Some(s) = sib {
                        self.charge(1)?;
                        if Self::visible(s) {
                            let mut all = Vec::new();
                            self.walk(s, true, &mut all)?;
                            for n in all.into_iter().rev() {
                                push(self, XN::N(n.id()), &mut out);
                            }
                        }
                        sib = s.prev_sibling();
                    }
                    cur = a.parent();
                }
            }
        }
        Ok(out)
    }

    // -- functions

    fn arg_nodes(&mut self, e: &Expr, c: &Ctx) -> R<Vec<XN>> {
        match self.eval(e, c)? {
            Val::Nodes(n) => Ok(n),
            _ => Err(Stop::Type),
        }
    }

    fn arg_str(&mut self, args: &[Expr], i: usize, c: &Ctx) -> R<Cow<'a, str>> {
        let s = match args.get(i) {
            Some(e) => {
                let v = self.eval(e, c)?;
                self.val_cow(v)
            }
            None => Cow::Borrowed(self.string_value(c.node)),
        };
        self.charge(1 + s.len() as u64 / 16)?;
        Ok(s)
    }

    fn call(&mut self, name: &str, args: &[Expr], c: &Ctx) -> R<Val> {
        Ok(match name {
            "last" => Val::Num(c.size as f64),
            "position" => Val::Num(c.pos as f64),
            "count" => Val::Num(self.arg_nodes(&args[0], c)?.len() as f64),
            "true" => Val::Bool(true),
            "false" => Val::Bool(false),
            "not" => {
                let v = self.eval(&args[0], c)?;
                Val::Bool(!self.to_bool(&v))
            }
            "boolean" => {
                let v = self.eval(&args[0], c)?;
                Val::Bool(self.to_bool(&v))
            }
            "string" => Val::Str(self.arg_str(args, 0, c)?.into_owned()),
            "number" => {
                let s = match args.first() {
                    Some(e) => {
                        let v = self.eval(e, c)?;
                        return Ok(Val::Num(self.to_num(&v)));
                    }
                    None => self.string_value_charged(c.node)?,
                };
                Val::Num(str_to_num(s))
            }
            "string-length" => Val::Num(self.arg_str(args, 0, c)?.chars().count() as f64),
            "normalize-space" => {
                let s = self.arg_str(args, 0, c)?;
                self.charge(s.len() as u64 / 16)?;
                Val::Str(
                    s.split(is_xml_space)
                        .filter(|w| !w.is_empty())
                        .collect::<Vec<_>>()
                        .join(" "),
                )
            }
            "concat" => {
                let mut s = String::new();
                for a in args {
                    let v = self.eval(a, c)?;
                    let piece = self.val_cow(v);
                    // A result never needs to be longer than a document can be.
                    if s.len() + piece.len() > MAX_STRING {
                        return Err(Stop::Meter);
                    }
                    self.charge(1 + piece.len() as u64 / 16)?;
                    s.push_str(&piece);
                }
                Val::Str(s)
            }
            "starts-with" | "contains" | "substring-before" | "substring-after" => {
                let a = self.arg_str(args, 0, c)?;
                let b = self.arg_str(args, 1, c)?;
                self.charge((a.len() / 16) as u64)?;
                match name {
                    "starts-with" => Val::Bool(a.starts_with(&*b)),
                    "contains" => Val::Bool(a.contains(&*b)),
                    "substring-before" => {
                        Val::Str(a.find(&*b).map(|i| a[..i].to_string()).unwrap_or_default())
                    }
                    _ => Val::Str(
                        a.find(&*b)
                            .map(|i| a[i + b.len()..].to_string())
                            .unwrap_or_default(),
                    ),
                }
            }
            "substring" => {
                let s = self.arg_str(args, 0, c)?;
                let start = {
                    let v = self.eval(&args[1], c)?;
                    round(self.to_num(&v))
                };
                let end = match args.get(2) {
                    Some(e) => {
                        let v = self.eval(e, c)?;
                        start + round(self.to_num(&v))
                    }
                    None => f64::INFINITY,
                };
                self.charge((s.len() / 16) as u64)?;
                Val::Str(
                    s.chars()
                        .enumerate()
                        .filter(|(i, _)| {
                            let p = (*i + 1) as f64;
                            p >= start && p < end
                        })
                        .map(|(_, ch)| ch)
                        .collect(),
                )
            }
            "translate" => {
                let s = self.arg_str(args, 0, c)?;
                let from: Vec<char> = self.arg_str(args, 1, c)?.chars().collect();
                let to: Vec<char> = self.arg_str(args, 2, c)?.chars().collect();
                self.charge((s.len() / 16) as u64)?;
                Val::Str(
                    s.chars()
                        .filter_map(|ch| match from.iter().position(|&f| f == ch) {
                            None => Some(ch),
                            Some(i) => to.get(i).copied(),
                        })
                        .collect(),
                )
            }
            "floor" | "ceiling" | "round" => {
                let v = self.eval(&args[0], c)?;
                let n = self.to_num(&v);
                Val::Num(match name {
                    "floor" => n.floor(),
                    "ceiling" => n.ceil(),
                    _ => round(n),
                })
            }
            "sum" => {
                let ns = self.arg_nodes(&args[0], c)?;
                self.charge(ns.len() as u64)?;
                let mut sum = 0.0;
                for &n in &ns {
                    sum += str_to_num(self.string_value_charged(n)?);
                }
                Val::Num(sum)
            }
            "local-name" | "name" => {
                let n = match args.first() {
                    Some(e) => self.arg_nodes(e, c)?.first().copied(),
                    None => Some(c.node),
                };
                Val::Str(n.map(|n| self.name_of(n)).unwrap_or_default())
            }
            "namespace-uri" => {
                let n = match args.first() {
                    Some(e) => self.arg_nodes(e, c)?.first().copied(),
                    None => Some(c.node),
                };
                // What a browser reports: an element's namespace (XHTML for an HTML element).
                Val::Str(match n {
                    Some(XN::N(id)) => match self.node(id).map(|r| r.value()) {
                        Some(Node::Element(e)) => e.name.ns.to_string(),
                        _ => String::new(),
                    },
                    _ => String::new(),
                })
            }
            "lang" => {
                let want = self.arg_str(args, 0, c)?.to_ascii_lowercase();
                let (XN::N(id) | XN::A(id, _)) = c.node;
                let mut cur = self.node(id);
                let mut found = false;
                while let Some(n) = cur {
                    self.charge(1)?;
                    if let Node::Element(e) = n.value() {
                        if let Some(l) = e.attr("lang").or_else(|| e.attr("xml:lang")) {
                            let l = l.to_ascii_lowercase();
                            found = l == want || l.starts_with(&format!("{want}-"));
                            break;
                        }
                    }
                    cur = n.parent();
                }
                Val::Bool(found)
            }
            "id" => {
                let v = self.eval(&args[0], c)?;
                let ids: Vec<String> = match &v {
                    Val::Nodes(ns) => {
                        let mut ids = Vec::new();
                        for &n in ns {
                            let t = self.string_value_charged(n)?;
                            ids.extend(t.split_whitespace().map(str::to_string));
                        }
                        ids
                    }
                    other => self
                        .to_str(other)
                        .split_whitespace()
                        .map(str::to_string)
                        .collect(),
                };
                let mut all = Vec::new();
                let root = self.tree.root();
                self.walk(root, false, &mut all)?;
                let hits: Vec<XN> = all
                    .into_iter()
                    .filter(|n| {
                        matches!(n.value(), Node::Element(e) if e.attr("id").is_some_and(|i| ids.iter().any(|w| w == i)))
                    })
                    .map(|n| XN::N(n.id()))
                    .collect();
                Val::Nodes(hits)
            }
            other => {
                debug_assert!(false, "function {other} is in FUNCS but not implemented");
                return Err(Stop::Type);
            }
        })
    }

    fn name_of(&self, n: XN) -> String {
        match n {
            XN::A(id, i) => self
                .node(id)
                .and_then(|r| match r.value() {
                    Node::Element(e) => e.attrs.get(i as usize).map(|(k, _)| k.local.to_string()),
                    _ => None,
                })
                .unwrap_or_default(),
            XN::N(id) => match self.node(id).map(|r| r.value()) {
                Some(Node::Element(e)) => e.name.local.to_string(),
                Some(Node::ProcessingInstruction(p)) => p.target.to_string(),
                _ => String::new(),
            },
        }
    }
}
