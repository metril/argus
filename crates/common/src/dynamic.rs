//! Dynamic filtering ("the matrix") and URL rules of uBlock Origin's "My rules", per profile.
//!
//! A faithful port of uBO's `dynamic-net-filtering.js` (`src des type action`, hosts) and
//! `url-net-filtering.js` (`src url type action`). A request is judged by the URL rules first
//! (the longest matching URL prefix under the page's host, then its parent domains, then `*`);
//! a hit of any action, `noop` included, ends it. Without a URL hit the host matrix decides: a
//! narrower destination hit stops the walk (`noop` too), then the party and type cells, then
//! the `* *` cell. The action is `block`, `allow` or `noop` (static filtering decides). Party is
//! by registrable domain.
//!
//! Every profile has two layers: the *permanent* rules (stored in their own table) and the
//! *session* rules, which are what requests are judged by. An edit in the popup goes to the
//! session; `commit` makes it permanent, `revert` throws it away. The compiled session layer is
//! swapped into the profile's [`crate::switches::SwitchCell`], so a change is live on the next
//! request, and a profile with none costs one atomic load.

use crate::db::{tables, DbError};
use crate::switches::{
    normalize_host, ImportMode, ImportReport, Result, SwitchError, SwitchStore, INERT_HOST,
    MAX_TEXT_BYTES,
};
use arc_swap::ArcSwapOption;
use redb::{Durability, ReadableTable};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

/// Most rules (host cells plus URL rules) a profile layer may hold.
pub const MAX_RULES: usize = 50_000;

/// What a rule does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Action {
    Block,
    Allow,
    /// Leave the decision to static filtering (and stop the walk for less specific rules).
    Noop,
}

impl Action {
    pub fn name(self) -> &'static str {
        match self {
            Action::Block => "block",
            Action::Allow => "allow",
            Action::Noop => "noop",
        }
    }

    pub fn from_name(n: &str) -> Option<Action> {
        match n {
            "block" => Some(Action::Block),
            "allow" => Some(Action::Allow),
            "noop" => Some(Action::Noop),
            _ => None,
        }
    }

    fn bits(self) -> u16 {
        match self {
            Action::Block => 1,
            Action::Allow => 2,
            Action::Noop => 3,
        }
    }

    fn from_bits(b: u16) -> Option<Action> {
        match b & 3 {
            1 => Some(Action::Block),
            2 => Some(Action::Allow),
            3 => Some(Action::Noop),
            _ => None,
        }
    }
}

/// The types a host rule may name, with their bit offset in a cell (uBO `typeBitOffsets`).
pub const TYPES: [(&str, u32); 7] = [
    ("*", 0),
    ("inline-script", 2),
    ("1p-script", 4),
    ("3p-script", 6),
    ("3p-frame", 8),
    ("image", 10),
    ("3p", 12),
];

fn offset(ty: &str) -> Option<u32> {
    TYPES.iter().find(|(n, _)| *n == ty).map(|(_, o)| *o)
}

/// Types the walk consults for the request's own type (uBO `supportedDynamicTypes`).
fn supported(ty: &str) -> bool {
    matches!(
        ty,
        "3p" | "image" | "inline-script" | "1p-script" | "3p-script" | "3p-frame"
    )
}

/// The source scope of requests that belong to no page (other extensions, the browser itself).
pub const BEHIND_THE_SCENE: &str = INERT_HOST;

// --- host names -------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq)]
enum Broaden {
    Host,
    V4,
    V6,
}

fn kind_of(h: &str) -> Broaden {
    // uBO: a name with a letter g-z, `_` or `-` is a host; `*.digits` an IPv4 address; `[` IPv6.
    if h.bytes().any(|b| matches!(b, b'g'..=b'z' | b'_' | b'-')) {
        return Broaden::Host;
    }
    if h.rfind('.')
        .is_some_and(|p| p + 1 < h.len() && h[p + 1..].bytes().all(|b| b.is_ascii_digit()))
    {
        return Broaden::V4;
    }
    if h.starts_with('[') {
        return Broaden::V6;
    }
    Broaden::Host
}

/// `host`, each parent in turn, then `*` (uBO `decomposeHostname`).
fn decompose(host: &str) -> Vec<&str> {
    let kind = kind_of(host);
    let mut out = vec![host];
    let mut cur = host;
    loop {
        let next = if cur == "*" || cur.is_empty() {
            break;
        } else {
            match kind {
                Broaden::Host => cur.find('.').map(|p| &cur[p + 1..]).unwrap_or("*"),
                Broaden::V4 => cur.rfind('.').map(|p| &cur[..p]).unwrap_or("*"),
                Broaden::V6 => "*",
            }
        };
        out.push(next);
        cur = next;
    }
    out
}

fn is_ip(h: &str) -> bool {
    h.starts_with('[') || h.contains(':') || h.bytes().all(|b| b.is_ascii_digit() || b == b'.')
}

/// uBO `is3rdParty(srcHostname, desHostname)`, quirks included.
pub fn is_third_party(src: &str, des: &str) -> bool {
    if des == "*" || src == "*" || src.is_empty() {
        return false;
    }
    let dom = if is_ip(src) {
        src
    } else {
        psl::domain_str(src).unwrap_or(src)
    };
    if !des.ends_with(dom) {
        return true;
    }
    des.len() != dom.len() && des.as_bytes()[des.len() - dom.len() - 1] != b'.'
}

// --- the editable set -----------------------------------------------------------------------

/// A URL rule's entry; a bucket keeps them ordered by increasing URL length.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrlEntry {
    pub url: String,
    pub action: Action,
}

/// The editable dynamic rules of one layer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DynRules {
    /// (source, destination) -> two bits per type.
    hosts: BTreeMap<(String, String), u16>,
    /// (source, type) -> entries ordered by URL length.
    urls: BTreeMap<(String, String), Vec<UrlEntry>>,
}

/// One rule of either kind, in text order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleRow {
    pub src: String,
    /// A host (or `*`), or a URL for a URL rule.
    pub dst: String,
    pub ty: String,
    pub action: Action,
    pub url: bool,
}

/// Why a line is not a dynamic rule.
pub fn bad_host(h: &str) -> bool {
    h != "*"
        && (h.is_empty()
            || h.len() > 253
            || h.bytes().any(|b| {
                !(b.is_ascii_digit()
                    || b.is_ascii_lowercase()
                    || matches!(b, b'_' | b'.' | b'[' | b']' | b':' | b'%' | b'-'))
            }))
}

fn ascii_host(h: &str) -> std::result::Result<String, String> {
    if h.is_ascii() || h == "*" {
        return Ok(h.to_string());
    }
    normalize_host(h).map_err(|e| e.to_string())
}

impl DynRules {
    pub fn new() -> Self {
        Self::default()
    }

    /// How many rules (host cells and URL rules) the layer holds.
    pub fn len(&self) -> usize {
        let cells: usize = self
            .hosts
            .values()
            .map(|b| TYPES.iter().filter(|(_, o)| (b >> o) & 3 != 0).count())
            .sum();
        cells + self.urls.values().map(Vec::len).sum::<usize>()
    }

    pub fn is_empty(&self) -> bool {
        self.hosts.is_empty() && self.urls.is_empty()
    }

    /// The action set at exactly this cell.
    pub fn cell(&self, src: &str, des: &str, ty: &str) -> Option<Action> {
        let o = offset(ty)?;
        let b = *self.hosts.get(&(src.to_string(), des.to_string()))?;
        Action::from_bits(b >> o)
    }

    /// Set (`Some`) or clear (`None`) one cell. False when nothing changed or the cell is not
    /// a valid one (a specific destination takes the `*` type only).
    pub fn set_cell(&mut self, src: &str, des: &str, ty: &str, action: Option<Action>) -> bool {
        let Some(o) = offset(ty) else { return false };
        if des != "*" && ty != "*" {
            return false;
        }
        let key = (src.to_string(), des.to_string());
        let old = self.hosts.get(&key).copied().unwrap_or(0);
        let new = (old & !(3 << o)) | (action.map_or(0, Action::bits) << o);
        if new == old {
            return false;
        }
        if new == 0 {
            self.hosts.remove(&key);
        } else {
            self.hosts.insert(key, new);
        }
        true
    }

    /// The action of one URL rule.
    pub fn url_cell(&self, src: &str, url: &str, ty: &str) -> Option<Action> {
        self.urls
            .get(&(src.to_string(), ty.to_string()))?
            .iter()
            .find(|e| e.url == url)
            .map(|e| e.action)
    }

    /// Set or clear one URL rule (uBO `setRule` / `removeRule`).
    pub fn set_url(&mut self, src: &str, url: &str, ty: &str, action: Option<Action>) -> bool {
        let key = (src.to_string(), ty.to_string());
        let Some(action) = action else {
            let Some(entries) = self.urls.get_mut(&key) else {
                return false;
            };
            let Some(i) = entries.iter().position(|e| e.url == url) else {
                return false;
            };
            entries.remove(i);
            if entries.is_empty() {
                self.urls.remove(&key);
            }
            return true;
        };
        let entries = self.urls.entry(key).or_default();
        if let Some(e) = entries.iter_mut().find(|e| e.url == url) {
            if e.action == action {
                return false;
            }
            e.action = action;
            return true;
        }
        let at = entries
            .iter()
            .position(|e| e.url.len() > url.len())
            .unwrap_or(entries.len());
        entries.insert(
            at,
            UrlEntry {
                url: url.to_string(),
                action,
            },
        );
        true
    }

    /// Every rule, hosts first, in text order.
    pub fn rows(&self) -> Vec<RuleRow> {
        let mut out = Vec::new();
        for ((src, des), bits) in &self.hosts {
            for (ty, o) in TYPES {
                if let Some(action) = Action::from_bits(bits >> o) {
                    out.push(RuleRow {
                        src: src.clone(),
                        dst: des.clone(),
                        ty: ty.to_string(),
                        action,
                        url: false,
                    });
                }
            }
        }
        let mut urls: Vec<RuleRow> = self
            .urls
            .iter()
            .flat_map(|((src, ty), es)| {
                es.iter().map(move |e| RuleRow {
                    src: src.clone(),
                    dst: e.url.clone(),
                    ty: ty.clone(),
                    action: e.action,
                    url: true,
                })
            })
            .collect();
        urls.sort_by(|a, b| (&a.src, &a.dst, &a.ty).cmp(&(&b.src, &b.dst, &b.ty)));
        out.extend(urls);
        out
    }

    /// uBO text: `src des type action`, one per line (host rules, then URL rules).
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        for r in self.rows() {
            out.push_str(&format!(
                "{} {} {} {}\n",
                r.src,
                r.dst,
                r.ty,
                r.action.name()
            ));
        }
        out
    }

    /// Store one rule line (`parts`: whitespace-split). The reason names why it is not one.
    pub fn add_line(&mut self, parts: &[&str]) -> std::result::Result<(), String> {
        if parts.len() < 4 {
            return Err("a dynamic rule is `source destination type action`".into());
        }
        let Some(action) = Action::from_name(parts[3]) else {
            return Err("the action must be block, allow or noop".into());
        };
        let src = ascii_host(parts[0])?;
        if bad_host(&src) {
            return Err("the source is not a host name".into());
        }
        // A URL rule has exactly four parts and a URL with a scheme.
        if parts[1].contains('/') {
            if parts.len() != 4 || parts[1].find("://").is_none_or(|p| p == 0) {
                return Err("a URL rule is `source URL type action`".into());
            }
            let ty = parts[2];
            if (ty != "*"
                && ty
                    .bytes()
                    .any(|b| !(b.is_ascii_lowercase() || matches!(b, b'_' | b'-'))))
                || matches!(ty, "doc" | "main_frame")
            {
                return Err("not a request type".into());
            }
            self.set_url(&src, parts[1], ty, Some(action));
            return Ok(());
        }
        if offset(parts[2]).is_none() {
            return Err(format!(
                "unknown type '{}'; one of {}",
                parts[2].chars().take(40).collect::<String>(),
                TYPES.map(|(n, _)| n).join(", ")
            ));
        }
        if parts[1] != "*" && parts[2] != "*" {
            return Err("a specific destination takes the type `*`".into());
        }
        let des = ascii_host(parts[1])?;
        if bad_host(&des) {
            return Err("the destination is not a host name".into());
        }
        self.set_cell(&src, &des, parts[2], Some(action));
        Ok(())
    }

    /// Fold `other` in: its rules override the same cells here.
    pub fn merge(&mut self, other: &DynRules) {
        for r in other.rows() {
            if r.url {
                self.set_url(&r.src, &r.dst, &r.ty, Some(r.action));
            } else {
                self.set_cell(&r.src, &r.dst, &r.ty, Some(r.action));
            }
        }
    }

    /// Read a rules text of only dynamic rules (the `/my-rules/dynamic` body): comments and
    /// blank lines are ignored, switch lines and bad lines are reported as skipped.
    pub fn parse(text: &str) -> Result<(DynRules, ImportReport)> {
        if text.len() > MAX_TEXT_BYTES {
            return Err(SwitchError::TooLarge(format!(
                "the text exceeds {MAX_TEXT_BYTES} bytes"
            )));
        }
        let mut rules = DynRules::new();
        let mut rep = ImportReport::default();
        for (i, raw) in text.lines().enumerate() {
            let t = raw.trim();
            if t.is_empty() || t.starts_with('#') || t.starts_with('!') || t.starts_with("//") {
                continue;
            }
            let parts: Vec<&str> = t.split_whitespace().collect();
            match rules.add_line(&parts) {
                Ok(()) => rep.applied += 1,
                Err(e) => rep.skip(i + 1, t, e),
            }
            if rules.len() > MAX_RULES {
                return Err(SwitchError::TooLarge(format!("at most {MAX_RULES} rules")));
            }
        }
        Ok((rules, rep))
    }

    /// The compiled form for the request path; `None` when there are no rules.
    pub fn compile(&self) -> Option<DynTable> {
        if self.is_empty() {
            return None;
        }
        let mut hosts: HashMap<Box<str>, HashMap<Box<str>, u16>> = HashMap::new();
        for ((s, d), b) in &self.hosts {
            hosts
                .entry(s.as_str().into())
                .or_default()
                .insert(d.as_str().into(), *b);
        }
        let mut urls: UrlTable = HashMap::new();
        for ((s, t), es) in &self.urls {
            urls.entry(s.as_str().into())
                .or_default()
                .insert(t.as_str().into(), es.clone().into_boxed_slice());
        }
        Some(DynTable { hosts, urls })
    }
}

// --- the compiled table ---------------------------------------------------------------------

/// What a walk found: the rule that decided, for the log (`src dst type action`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit<'a> {
    pub action: Action,
    /// The source (the page host or one of its parents, or `*`) the rule is under.
    pub src: &'a str,
    /// The destination host (`*` for a type rule), or the URL prefix of a URL rule.
    pub dst: &'a str,
    pub ty: &'a str,
    pub url_rule: bool,
}

impl Hit<'_> {
    /// The rule as text, as the request log shows it.
    pub fn rule(&self) -> String {
        format!(
            "{} {} {} {}",
            self.src,
            self.dst,
            self.ty,
            self.action.name()
        )
    }
}

/// URL rules by source, then by request type.
type UrlTable = HashMap<Box<str>, HashMap<Box<str>, Box<[UrlEntry]>>>;

/// A profile's compiled dynamic rules.
#[derive(Debug, Default)]
pub struct DynTable {
    hosts: HashMap<Box<str>, HashMap<Box<str>, u16>>,
    urls: UrlTable,
}

impl DynTable {
    /// Any URL rules at all (a request's URL is only looked at then).
    pub fn has_urls(&self) -> bool {
        !self.urls.is_empty()
    }

    /// uBO `evaluateCellZ`: the first source of the chain with a non-empty cell for (des, type).
    fn z<'a>(&self, chain: &[&'a str], des: &str, ty: &str) -> Option<(Action, &'a str)> {
        let o = offset(ty)?;
        chain.iter().find_map(|s| {
            let b = *self.hosts.get(*s)?.get(des)?;
            Action::from_bits(b >> o).map(|a| (a, *s))
        })
    }

    /// uBO `evaluateCellZY`: judge a request from `src` (the page host) to `des` (its host) of
    /// request type `ty` (`script`, `sub_frame`, `object`, `image`, `inline-script`, ...).
    pub fn evaluate<'a>(&self, src: &'a str, des: &'a str, ty: &'a str) -> Option<Hit<'a>> {
        if des.is_empty() {
            return None;
        }
        let chain = decompose(src);
        let hit = |(action, s): (Action, &'a str), dst: &'a str, t: &'a str| {
            Some(Hit {
                action,
                src: s,
                dst,
                ty: t,
                url_rule: false,
            })
        };
        // Specific destination, any party, any type.
        for d in decompose(des) {
            if d == "*" {
                break;
            }
            if let Some(r) = self.z(&chain, d, "*") {
                return hit(r, d, "*");
            }
        }
        let third = is_third_party(src, des);
        if third {
            if ty == "script" {
                if let Some(r) = self.z(&chain, "*", "3p-script") {
                    return hit(r, "*", "3p-script");
                }
            } else if ty == "sub_frame" || ty == "object" {
                if let Some(r) = self.z(&chain, "*", "3p-frame") {
                    return hit(r, "*", "3p-frame");
                }
            }
            if let Some(r) = self.z(&chain, "*", "3p") {
                return hit(r, "*", "3p");
            }
        } else if ty == "script" {
            if let Some(r) = self.z(&chain, "*", "1p-script") {
                return hit(r, "*", "1p-script");
            }
        }
        if supported(ty) {
            if let Some(r) = self.z(&chain, "*", ty) {
                return hit(r, "*", ty);
            }
            if ty.starts_with("3p-") {
                if let Some(r) = self.z(&chain, "*", "3p") {
                    return hit(r, "*", "3p");
                }
            }
        }
        if let Some(r) = self.z(&chain, "*", "*") {
            return hit(r, "*", "*");
        }
        None
    }

    /// uBO `DynamicURLRuleFiltering.evaluateZ`.
    pub fn evaluate_url<'a>(&'a self, src: &'a str, url: &str, ty: &'a str) -> Option<Hit<'a>> {
        if self.urls.is_empty() {
            return None;
        }
        for s in decompose(src) {
            let Some(by_type) = self.urls.get(s) else {
                continue;
            };
            for t in [ty, "*"] {
                let Some(entries) = by_type.get(t) else {
                    continue;
                };
                if let Some(e) = longest_prefix(entries, url) {
                    return Some(Hit {
                        action: e.action,
                        src: s,
                        dst: &e.url,
                        ty: if t == "*" { "*" } else { ty },
                        url_rule: true,
                    });
                }
            }
        }
        None
    }

    /// The whole judgement of a request: URL rules, then (only without a URL hit) the host
    /// matrix. `noop` is returned as such: the caller leaves the decision to static filtering.
    pub fn decide<'a>(
        &'a self,
        src: &'a str,
        url: &str,
        des: &'a str,
        ty: &'a str,
    ) -> Option<Hit<'a>> {
        self.evaluate_url(src, url, ty)
            .or_else(|| self.evaluate(src, des, ty))
    }
}

/// uBO `indexOfMatch`: of the entries (ordered by length) the longest one that is a prefix.
fn longest_prefix<'e>(entries: &'e [UrlEntry], url: &str) -> Option<&'e UrlEntry> {
    entries
        .iter()
        .rev()
        .filter(|e| e.url.len() <= url.len())
        .find(|e| url.starts_with(e.url.as_str()))
}

/// The popup's old per-site grid wrote `||H^$domain=S` (block) and `@@||H^$domain=S` (allow)
/// custom rules. Split a custom-rules text into what stays and the grid rules as
/// `(site, host, action)`: only lines of exactly that shape (one site, no other option).
pub fn split_grid_rules(custom: &str) -> (String, Vec<(String, String, Action)>) {
    let mut kept = String::new();
    let mut grid = Vec::new();
    for line in custom.lines() {
        match grid_rule(line.trim()) {
            Some(g) => grid.push(g),
            None => {
                kept.push_str(line);
                kept.push('\n');
            }
        }
    }
    (kept, grid)
}

fn grid_rule(l: &str) -> Option<(String, String, Action)> {
    let (action, rest) = match l.strip_prefix("@@") {
        Some(r) => (Action::Allow, r),
        None => (Action::Block, l),
    };
    let rest = rest.strip_prefix("||")?;
    let (host, site) = rest.split_once("^$domain=")?;
    let ok =
        |h: &str| !h.is_empty() && !bad_host(h) && h != "*" && !h.contains([':', '[', ']', '%']);
    (ok(host) && ok(site)).then(|| (site.to_string(), host.to_string(), action))
}

/// Host and source of a request URL as the matrix sees them: lowercase, no port or userinfo.
pub fn host_of(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let auth = rest.split(['/', '?', '#']).next().unwrap_or("");
    let auth = auth.rsplit_once('@').map_or(auth, |(_, h)| h);
    if let Some(close) = auth.strip_prefix('[').and_then(|_| auth.find(']')) {
        return &auth[..=close];
    }
    auth.split(':').next().unwrap_or("").trim_end_matches('.')
}

// --- the profile's live cell --------------------------------------------------------------------

/// A profile's live compiled session rules: what the request path loads.
#[derive(Default)]
pub struct DynCell {
    table: ArcSwapOption<DynTable>,
}

impl DynCell {
    /// The live table, `None` while the profile has no dynamic rules.
    pub fn load(&self) -> arc_swap::Guard<Option<Arc<DynTable>>> {
        self.table.load()
    }

    pub(crate) fn install(&self, t: Option<DynTable>) {
        self.table.store(t.map(Arc::new));
    }
}

// --- storage ---------------------------------------------------------------------------------------

/// A profile's two layers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Layers {
    pub permanent: DynRules,
    pub session: DynRules,
}

impl Layers {
    /// Do the layers differ (an uncommitted edit)?
    pub fn dirty(&self) -> bool {
        self.permanent != self.session
    }
}

#[derive(Serialize, Deserialize)]
struct Stored {
    text: String,
}

fn load_row(store: &SwitchStore, id: u64) -> Result<DynRules> {
    store.db.read(|r| {
        let t = r.open_table(tables::DYNAMIC).map_err(DbError::from)?;
        match t.get(id).map_err(DbError::from)? {
            Some(v) => {
                let st: Stored = serde_json::from_slice(v.value()).map_err(|e| {
                    SwitchError::Db(DbError::Storage(format!("dynamic rules: {e}")))
                })?;
                Ok(DynRules::parse(&st.text)?.0)
            }
            None => Ok(DynRules::new()),
        }
    })
}

impl SwitchStore {
    /// The layers of profile `id`, loaded from the database on first use.
    fn dyn_layers(&self, id: u64) -> Result<Layers> {
        if let Some(l) = self.dyn_layers.lock().get(&id) {
            return Ok(l.clone());
        }
        let permanent = load_row(self, id)?;
        let l = Layers {
            session: permanent.clone(),
            permanent,
        };
        Ok(self.dyn_layers.lock().entry(id).or_insert(l).clone())
    }

    /// Install the session layer of `id` into its live cell (called while the cell is built).
    pub(crate) fn dyn_install_loaded(&self, id: u64, cell: &crate::switches::SwitchCell) {
        match self.dyn_layers(id) {
            Ok(l) => cell.dynamic.install(l.session.compile()),
            Err(e) => tracing::warn!("dynamic rules of profile {id} could not be read: {e}"),
        }
    }

    /// Both layers of profile `id`.
    pub fn dynamic(&self, id: u64) -> Result<Layers> {
        self.dyn_layers(id)
    }

    fn dyn_put(&self, id: u64, l: Layers) -> Result<()> {
        let cell = self.cell(id);
        cell.dynamic.install(l.session.compile());
        self.dyn_layers.lock().insert(id, l);
        Ok(())
    }

    /// Edit the session layer (what requests are judged by): live at once, not stored.
    pub fn dynamic_edit<R>(
        &self,
        id: u64,
        f: impl FnOnce(&mut DynRules) -> Result<R>,
    ) -> Result<R> {
        let _w = self.dyn_write.lock();
        self.cell(id);
        let mut l = self.dyn_layers(id)?;
        let mut new = l.session.clone();
        let out = f(&mut new)?;
        if new.len() > MAX_RULES {
            return Err(SwitchError::TooLarge(format!("at most {MAX_RULES} rules")));
        }
        if new != l.session {
            l.session = new;
            self.dyn_put(id, l)?;
        }
        Ok(out)
    }

    /// Write the permanent layer of `id` in one transaction.
    fn dyn_store(&self, id: u64, rules: &DynRules) -> Result<()> {
        self.db.write(Durability::Immediate, |txn| {
            if id != 0
                && txn
                    .open_table(tables::PROFILES)
                    .map_err(DbError::from)?
                    .get(id)
                    .map_err(DbError::from)?
                    .is_none()
            {
                return Err(SwitchError::NoProfile);
            }
            let mut t = txn.open_table(tables::DYNAMIC).map_err(DbError::from)?;
            if rules.is_empty() {
                t.remove(id).map_err(DbError::from)?;
            } else {
                let b = serde_json::to_vec(&Stored {
                    text: rules.to_text(),
                })
                .map_err(|e| SwitchError::Db(DbError::Storage(e.to_string())))?;
                t.insert(id, b.as_slice()).map_err(DbError::from)?;
            }
            Ok::<_, SwitchError>(())
        })
    }

    /// Make the session rules permanent (the popup's padlock).
    pub fn dynamic_commit(&self, id: u64) -> Result<()> {
        let _w = self.dyn_write.lock();
        self.cell(id);
        let mut l = self.dyn_layers(id)?;
        if !l.dirty() {
            return Ok(());
        }
        self.dyn_store(id, &l.session)?;
        l.permanent = l.session.clone();
        self.dyn_put(id, l)
    }

    /// Throw the session edits away: the permanent rules apply again.
    pub fn dynamic_revert(&self, id: u64) -> Result<()> {
        let _w = self.dyn_write.lock();
        self.cell(id);
        let mut l = self.dyn_layers(id)?;
        if !l.dirty() {
            return Ok(());
        }
        l.session = l.permanent.clone();
        self.dyn_put(id, l)
    }

    /// Replace the permanent layer; the session layer becomes the same (what the dashboard
    /// edits is what applies).
    pub fn dynamic_set_permanent(&self, id: u64, rules: DynRules) -> Result<()> {
        if rules.len() > MAX_RULES {
            return Err(SwitchError::TooLarge(format!("at most {MAX_RULES} rules")));
        }
        let _w = self.dyn_write.lock();
        self.cell(id);
        let l = self.dyn_layers(id)?;
        if l.permanent == rules && l.session == rules {
            return Ok(());
        }
        self.dyn_store(id, &rules)?;
        self.dyn_put(
            id,
            Layers {
                permanent: rules.clone(),
                session: rules,
            },
        )
    }

    /// Merge or replace with imported rules (both layers: uncommitted edits survive a merge).
    pub fn dynamic_import(&self, id: u64, rules: &DynRules, mode: ImportMode) -> Result<()> {
        let _w = self.dyn_write.lock();
        self.cell(id);
        let l = self.dyn_layers(id)?;
        let mut new = l.clone();
        match mode {
            ImportMode::Replace => {
                new.permanent = rules.clone();
                new.session = rules.clone();
            }
            ImportMode::Merge => {
                new.permanent.merge(rules);
                new.session.merge(rules);
            }
        }
        if new.permanent.len() > MAX_RULES || new.session.len() > MAX_RULES {
            return Err(SwitchError::TooLarge(format!("at most {MAX_RULES} rules")));
        }
        if new == l {
            return Ok(());
        }
        if new.permanent != l.permanent {
            self.dyn_store(id, &new.permanent)?;
        }
        self.dyn_put(id, new)
    }

    /// The profile's My rules text: the switches, then the permanent dynamic and URL rules.
    pub fn export_text(&self, id: u64) -> Result<String> {
        let mut t = self.get(id)?.rules.to_text();
        t.push_str(&self.dyn_layers(id)?.permanent.to_text());
        Ok(t)
    }

    /// Forget the layers of a deleted profile.
    pub(crate) fn dyn_forget(&self, id: u64) {
        self.dyn_layers.lock().remove(&id);
    }

    /// One-shot migration of the popup's old grid rules (see [`split_grid_rules`]) out of the
    /// default profile's custom rules `custom` into its permanent dynamic rules (`src host * block|allow`).
    /// Returns the custom rules to keep when it ran now (`None`: it ran before). The caller writes
    /// them back when they differ from `custom`.
    pub fn migrate_grid_rules(&self, id: u64, custom: &str) -> Result<Option<String>> {
        self.dynamic_migrate_once("dynamic_grid_migrated", || {
            let (kept, grid) = split_grid_rules(custom);
            if !grid.is_empty() {
                let mut moved = DynRules::new();
                let have = self.dyn_layers(id)?.permanent;
                for (site, host, action) in grid {
                    if have.cell(&site, &host, "*").is_none() {
                        moved.set_cell(&site, &host, "*", Some(action));
                    }
                }
                self.dynamic_import(id, &moved, ImportMode::Merge)?;
            }
            Ok(Some(kept))
        })
    }

    /// Run `f` once, in one transaction, the first time it is asked for under `key` (a one-shot
    /// migration). `f` returns what to store as the permanent layer of the default profile.
    pub fn dynamic_migrate_once<R>(
        &self,
        key: &str,
        f: impl FnOnce() -> Result<Option<R>>,
    ) -> Result<Option<R>> {
        let done = self.db.read(|r| {
            let t = r.open_table(tables::META).map_err(DbError::from)?;
            Ok::<_, SwitchError>(t.get(key).map_err(DbError::from)?.is_some())
        })?;
        if done {
            return Ok(None);
        }
        let out = f()?;
        self.db.write(Durability::Immediate, |txn| {
            let mut t = txn.open_table(tables::META).map_err(DbError::from)?;
            t.insert(key, b"1".as_slice()).map_err(DbError::from)?;
            Ok::<_, SwitchError>(())
        })?;
        Ok(out)
    }
}

#[cfg(test)]
mod tests;
