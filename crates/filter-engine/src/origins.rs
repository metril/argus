//! Which list each compiled network rule came from. adblock-rust reports the matched rule as
//! text (its converted form) but not its list, so the build records `hash(rule text) -> list`
//! next to the per-list rule texts; the engine generation keeps the table.
//!
//! Stored as two parallel arrays sorted by hash (10 bytes per rule, binary search). Pure domain
//! rules are not here: the domain set carries their list.
//!
//! The table also carries the host-scoped cosmetic rules whose selector text a generic rule shares
//! ([`RuleOrigins::overlap`]): adblock-rust merges the two into one set of selectors, so the page
//! cannot otherwise tell a generic hide from a site's own rule that happens to read the same.

use sha2::{Digest, Sha256};

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RuleOrigins {
    ids: Vec<String>,
    keys: Vec<u64>,
    lists: Vec<u16>,
    overlap: Vec<String>,
}

/// The cosmetic separators of an engine rule line, longest first at one position.
const COSMETIC_SEPS: [&str; 4] = ["#@?#", "#?#", "#@#", "##"];

/// `(position of the separator, selector)` of a hide / unhide rule line, `None` for anything
/// else (network rules, scriptlets, style or snippet separators).
fn cosmetic_parts(line: &str) -> Option<(usize, &str)> {
    if line.starts_with("||") || line.starts_with('|') || line.starts_with("@@") {
        return None;
    }
    let (at, sep) = COSMETIC_SEPS
        .iter()
        .filter_map(|s| line.find(s).map(|i| (i, *s)))
        .min_by_key(|(i, s)| (*i, std::cmp::Reverse(s.len())))?;
    let sel = &line[at + sep.len()..];
    (!sel.is_empty() && !sel.starts_with("+js(")).then_some((at, sel))
}

/// A rule whose domains are all negated (`~a.com##div[x]`) is a generic rule with exceptions;
/// adblock-rust keeps it with the generic ones.
fn only_negated(domains: &str) -> bool {
    domains.split(',').all(|d| d.trim().starts_with('~'))
}

fn hash(rule: &str) -> u64 {
    // Stable across builds and platforms (DefaultHasher is not), since the table is persisted.
    let d = Sha256::digest(rule.as_bytes());
    u64::from_le_bytes(d[..8].try_into().expect("8 bytes"))
}

impl RuleOrigins {
    /// Table for `ids`; `rules` yields `(list index, rule text)`.
    pub fn build<'a>(ids: Vec<String>, rules: impl Iterator<Item = (usize, &'a str)>) -> Self {
        let mut generic: std::collections::HashSet<&'a str> = Default::default();
        let mut scoped: Vec<(&'a str, &'a str)> = Vec::new();
        let mut v: Vec<(u64, u16)> = rules
            .filter(|(l, _)| *l <= u16::MAX as usize)
            .map(|(l, r)| {
                if let Some((at, sel)) = cosmetic_parts(r.trim()) {
                    // adblock-rust keeps a generic selector that starts with `.` or `#` apart (the
                    // page asks for it by class or id, `hidden_class_id_selectors`) and a generic
                    // procedural one nowhere: only the rest merges with a site's own rules.
                    if at == 0 || only_negated(&r.trim()[..at]) {
                        if !sel.starts_with(['.', '#']) {
                            generic.insert(sel);
                        }
                    } else {
                        scoped.push((sel, r.trim()));
                    }
                }
                (hash(r.trim()), l as u16)
            })
            .collect();
        let mut overlap: Vec<String> = scoped
            .into_iter()
            .filter(|(sel, _)| generic.contains(sel))
            .map(|(_, line)| line.to_string())
            .collect();
        overlap.sort_unstable();
        overlap.dedup();
        // First list wins on a (cross-list duplicate) hash, as the build's own dedupe does.
        v.sort_by_key(|(k, _)| *k);
        v.dedup_by_key(|(k, _)| *k);
        Self {
            ids,
            keys: v.iter().map(|(k, _)| *k).collect(),
            lists: v.iter().map(|(_, l)| *l).collect(),
            overlap,
        }
    }

    /// The host-scoped cosmetic rules (hides and their `#@#` exceptions) whose selector text a
    /// generic rule of the same build also has, one line each.
    pub fn overlap(&self) -> &[String] {
        &self.overlap
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// The list id of the compiled rule `rule` (as adblock-rust reports it).
    pub fn lookup(&self, rule: &str) -> Option<&str> {
        self.lookup_index(rule)
            .and_then(|l| self.ids.get(l as usize))
            .map(String::as_str)
    }

    /// Like [`Self::lookup`], as an index into [`Self::ids`].
    pub fn lookup_index(&self, rule: &str) -> Option<u16> {
        if self.keys.is_empty() {
            return None;
        }
        let i = self.keys.binary_search(&hash(rule.trim())).ok()?;
        Some(self.lists[i])
    }

    /// The build's list ids, in build order (the indexes [`Self::lookup_index`] returns).
    pub fn ids(&self) -> &[String] {
        &self.ids
    }

    /// Serialized form: `n_ids u32 | (len u32, bytes)* | n u64 | keys u64* | lists u16* |
    /// n_overlap u32 | (len u32, bytes)*`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut o = Vec::with_capacity(16 + self.keys.len() * 10);
        o.extend_from_slice(&(self.ids.len() as u32).to_le_bytes());
        for id in &self.ids {
            o.extend_from_slice(&(id.len() as u32).to_le_bytes());
            o.extend_from_slice(id.as_bytes());
        }
        o.extend_from_slice(&(self.keys.len() as u64).to_le_bytes());
        for k in &self.keys {
            o.extend_from_slice(&k.to_le_bytes());
        }
        for l in &self.lists {
            o.extend_from_slice(&l.to_le_bytes());
        }
        o.extend_from_slice(&(self.overlap.len() as u32).to_le_bytes());
        for r in &self.overlap {
            o.extend_from_slice(&(r.len() as u32).to_le_bytes());
            o.extend_from_slice(r.as_bytes());
        }
        o
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, String> {
        fn take<'a>(b: &mut &'a [u8], n: usize) -> Result<&'a [u8], String> {
            if b.len() < n {
                return Err("short rule origins".into());
            }
            let (h, t) = b.split_at(n);
            *b = t;
            Ok(h)
        }
        let mut b = b;
        let n_ids = u32::from_le_bytes(take(&mut b, 4)?.try_into().unwrap()) as usize;
        let mut ids = Vec::new();
        for _ in 0..n_ids {
            let n = u32::from_le_bytes(take(&mut b, 4)?.try_into().unwrap()) as usize;
            ids.push(String::from_utf8(take(&mut b, n)?.to_vec()).map_err(|_| "bad origin id")?);
        }
        let n = u64::from_le_bytes(take(&mut b, 8)?.try_into().unwrap()) as usize;
        let need = n.checked_mul(10).ok_or("bad rule origins")?;
        if b.len() < need {
            return Err("bad rule origins length".into());
        }
        let keys: Vec<u64> = b[..n * 8]
            .chunks_exact(8)
            .map(|c| u64::from_le_bytes(c.try_into().unwrap()))
            .collect();
        let lists: Vec<u16> = b[n * 8..need]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes(c.try_into().unwrap()))
            .collect();
        let mut b = &b[need..];
        let n_ov = u32::from_le_bytes(take(&mut b, 4)?.try_into().unwrap()) as usize;
        let mut overlap = Vec::new();
        for _ in 0..n_ov {
            let n = u32::from_le_bytes(take(&mut b, 4)?.try_into().unwrap()) as usize;
            overlap.push(
                String::from_utf8(take(&mut b, n)?.to_vec()).map_err(|_| "bad overlap rule")?,
            );
        }
        if !b.is_empty() {
            return Err("bad rule origins length".into());
        }
        if lists.iter().any(|l| *l as usize >= ids.len()) || keys.windows(2).any(|w| w[0] >= w[1]) {
            return Err("inconsistent rule origins".into());
        }
        Ok(Self {
            ids,
            keys,
            lists,
            overlap,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookup_and_round_trip() {
        let o = RuleOrigins::build(
            vec!["a".into(), "b".into()],
            [
                (0, "||x.test^$script"),
                (1, "||y.test^"),
                (1, "||x.test^$script"),
            ]
            .into_iter(),
        );
        assert_eq!(o.lookup("||x.test^$script"), Some("a"));
        assert_eq!(o.lookup("||y.test^"), Some("b"));
        assert_eq!(o.lookup("||z.test^"), None);
        let r = RuleOrigins::from_bytes(&o.to_bytes()).unwrap();
        assert_eq!(r, o);
        assert!(RuleOrigins::from_bytes(&o.to_bytes()[..7]).is_err());
    }

    /// Only a host-scoped rule that shares its selector text with a generic one is kept.
    #[test]
    fn overlap_is_the_scoped_rules_a_generic_rule_shares() {
        let o = RuleOrigins::build(
            vec!["a".into()],
            [
                (0, "##div[data-ad]"),
                (0, "site.test##div[data-ad]"),
                (0, "site.test#@#div[data-ad]"),
                (0, "site.test##div.only-here"),
                (0, "##.by-class"),
                (0, "site.test##.by-class"),
                (0, "other.test##[data-y]:not(.z)"),
                (0, "##[data-y]:not(.z)"),
                (0, "||ad-x.test^"),
                (0, "site.test##+js(set-constant, a, b)"),
            ]
            .into_iter(),
        );
        assert_eq!(
            o.overlap(),
            [
                "other.test##[data-y]:not(.z)",
                "site.test##div[data-ad]",
                "site.test#@#div[data-ad]"
            ]
        );
        assert_eq!(RuleOrigins::from_bytes(&o.to_bytes()).unwrap(), o);
    }

    /// `~a.test##x` is generic (a hide with an exception for a.test), not a site's own rule.
    #[test]
    fn a_rule_with_only_negated_domains_is_generic() {
        let o = RuleOrigins::build(
            vec!["a".into()],
            [
                (0, "~a.test##div[x]"),
                (0, "b.test##div[x]"),
                (0, "~a.test,~c.test##div[y]"),
                (0, "d.test,~e.test##div[y]"),
                (0, "~a.test##div[z]"),
                (0, "f.test##div[w]"),
            ]
            .into_iter(),
        );
        // `div[x]` and `div[y]` have a generic rule: the site rules that share them are kept; the
        // negated-only rules are not kept (they are the generic ones); `div[w]` has none.
        assert_eq!(o.overlap(), ["b.test##div[x]", "d.test,~e.test##div[y]"]);
    }
}
