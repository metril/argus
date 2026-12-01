//! AdGuard `$extension`: an exception that switches userscripts off (AdGuard KB "$extension").
//!
//! `@@||site^$extension` disables every userscript on the page; `$extension="Name"|'Other'|bare`
//! disables those named; `$extension=~"Name"` disables all but the named ones (the `~` sits outside
//! the quotes). Inside quotes `\"`, `\|`, `\,` and `\\` are literal characters. Negated and plain
//! names cannot be mixed in one modifier.

/// What one `$extension` modifier says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UserscriptSpec {
    All,
    Only(Vec<String>),
    AllExcept(Vec<String>),
}

impl UserscriptSpec {
    /// Parse the modifier's value (`None` or empty: every userscript).
    pub fn parse(val: Option<&str>) -> Result<Self, String> {
        let v = val.map(str::trim).unwrap_or("");
        if v.is_empty() {
            return Ok(Self::All);
        }
        let mut names: Vec<(bool, String)> = Vec::new();
        let mut it = v.chars().peekable();
        loop {
            while it.peek().is_some_and(|c| c.is_whitespace()) {
                it.next();
            }
            let neg = it.next_if_eq(&'~').is_some();
            let mut name = String::new();
            match it.peek().copied() {
                Some(q @ ('"' | '\'')) => {
                    it.next();
                    loop {
                        match it.next() {
                            Some('\\') => match it.next() {
                                Some(c) => name.push(c),
                                None => return Err("a `\\` ends the `$extension` value".into()),
                            },
                            Some(c) if c == q => break,
                            Some(c) => name.push(c),
                            None => return Err("unterminated quote in `$extension`".into()),
                        }
                    }
                    while it.peek().is_some_and(|c| c.is_whitespace()) {
                        it.next();
                    }
                    if it.peek().is_some_and(|c| *c != '|') {
                        return Err("text after a quoted `$extension` name".into());
                    }
                }
                _ => {
                    while let Some(&c) = it.peek() {
                        if c == '|' {
                            break;
                        }
                        it.next();
                        if c == '\\' {
                            if let Some(n) = it.next() {
                                name.push(n);
                            }
                        } else {
                            name.push(c);
                        }
                    }
                    name = name.trim().to_string();
                }
            }
            if name.is_empty() {
                return Err("empty userscript name in `$extension`".into());
            }
            names.push((neg, name));
            match it.next() {
                Some('|') => continue,
                None => break,
                Some(_) => return Err("bad `$extension` value".into()),
            }
        }
        let neg = names.iter().filter(|(n, _)| *n).count();
        let list: Vec<String> = names.into_iter().map(|(_, n)| n).collect();
        if neg == 0 {
            Ok(Self::Only(list))
        } else if neg == list.len() {
            Ok(Self::AllExcept(list))
        } else {
            Err("`$extension` cannot mix negated and plain names".into())
        }
    }
}

/// The userscripts the matching exceptions of a page switch off.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UserscriptOff {
    all: bool,
    only: Vec<String>,
    except: Vec<Vec<String>>,
}

impl UserscriptOff {
    pub fn all() -> Self {
        Self {
            all: true,
            ..Self::default()
        }
    }

    /// Add one exception's spec.
    pub fn add(&mut self, spec: &UserscriptSpec) {
        match spec {
            UserscriptSpec::All => self.all = true,
            UserscriptSpec::Only(n) => self.only.extend(n.iter().cloned()),
            UserscriptSpec::AllExcept(n) => self.except.push(n.clone()),
        }
    }

    /// Nothing is switched off.
    pub fn is_empty(&self) -> bool {
        !self.all && self.only.is_empty() && self.except.is_empty()
    }

    /// Is the userscript named `name` switched off? A name an exclusion list spares stays on unless
    /// another exception names it or excludes a different set.
    pub fn disables(&self, name: &str) -> bool {
        self.all
            || self.only.iter().any(|n| n == name)
            || self.except.iter().any(|set| !set.iter().any(|n| n == name))
    }

    /// Every userscript is switched off.
    pub fn is_all(&self) -> bool {
        self.all
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(v: &str) -> Result<UserscriptSpec, String> {
        UserscriptSpec::parse(Some(v))
    }

    #[test]
    fn kb_examples() {
        assert_eq!(UserscriptSpec::parse(None), Ok(UserscriptSpec::All));
        assert_eq!(
            spec("\"AdGuard Assistant\""),
            Ok(UserscriptSpec::Only(vec!["AdGuard Assistant".into()]))
        );
        assert_eq!(
            spec("MyUserscript"),
            Ok(UserscriptSpec::Only(vec!["MyUserscript".into()]))
        );
        assert_eq!(
            spec("'AdGuard Assistant'|'AdGuard Popup Blocker'"),
            Ok(UserscriptSpec::Only(vec![
                "AdGuard Assistant".into(),
                "AdGuard Popup Blocker".into()
            ]))
        );
        assert_eq!(
            spec("~\"AdGuard Assistant\""),
            Ok(UserscriptSpec::AllExcept(vec!["AdGuard Assistant".into()]))
        );
        assert_eq!(
            spec("~\"A\"|~\"B\""),
            Ok(UserscriptSpec::AllExcept(vec!["A".into(), "B".into()]))
        );
        assert_eq!(
            spec(r#""AdGuard \"Assistant\"""#),
            Ok(UserscriptSpec::Only(vec!["AdGuard \"Assistant\"".into()]))
        );
        assert_eq!(
            spec(r#""userscript name, with \"quote\"""#),
            Ok(UserscriptSpec::Only(vec![
                "userscript name, with \"quote\"".into()
            ]))
        );
        assert!(spec("\"A\"|~\"B\"").is_err());
        assert!(spec("\"A").is_err());
    }

    #[test]
    fn off_set_combines_exceptions() {
        let mut o = UserscriptOff::default();
        assert!(o.is_empty() && !o.disables("A"));
        o.add(&spec("\"A\"").unwrap());
        assert!(o.disables("A") && !o.disables("B"));
        let mut o = UserscriptOff::default();
        o.add(&spec("~\"A\"").unwrap());
        assert!(!o.disables("A") && o.disables("B"));
        // Another exception naming A switches it off after all.
        o.add(&spec("A").unwrap());
        assert!(o.disables("A"));
        o.add(&UserscriptSpec::All);
        assert!(o.is_all() && o.disables("anything"));
    }
}
