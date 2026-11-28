//! The unsaved My rules text, kept for this browser tab (`sessionStorage`).
//!
//! A draft belongs to one account (its key ends with the user id) and remembers what it was
//! typed over: the `ETag` and a hash of the saved rules at that time. Restoring it later is only
//! silent while the saved rules are still those; otherwise the user chooses. Drafts are dropped
//! only by an explicit logout: an expired session keeps its user's text.

use serde::{Deserialize, Serialize};

const PREFIX: &str = "argus.filters.my-rules.draft";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Draft {
    pub user: String,
    pub base_etag: Option<String>,
    pub base_hash: String,
    pub text: String,
}

/// FNV-1a over the text, in hex: stable across reloads, no dependencies.
pub fn hash_text(t: &str) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in t.as_bytes() {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{h:016x}")
}

pub fn key_for(user: &str) -> String {
    format!("{PREFIX}.{user}")
}

pub fn encode(d: &Draft) -> String {
    serde_json::to_string(d).unwrap_or_default()
}

/// The draft in `raw` when it is well formed and belongs to `user`.
pub fn decode(raw: &str, user: &str) -> Option<Draft> {
    serde_json::from_str::<Draft>(raw)
        .ok()
        .filter(|d| d.user == user)
}

/// What to do with a draft found at load time.
#[derive(Debug, Clone, PartialEq)]
pub enum Restore {
    /// No draft, or it is what is saved already.
    Nothing,
    /// The draft sits on the saved rules it was typed over: put it back.
    Restored(String),
    /// The saved rules changed since: show the conflict, with the draft as "mine".
    Stale(String),
}

pub fn judge(draft: Option<Draft>, server_etag: &Option<String>, server_text: &str) -> Restore {
    let Some(d) = draft else {
        return Restore::Nothing;
    };
    if d.text == server_text {
        return Restore::Nothing;
    }
    if d.base_etag == *server_etag && d.base_hash == hash_text(server_text) {
        Restore::Restored(d.text)
    } else {
        Restore::Stale(d.text)
    }
}

/// What a draft was typed over: the ETag and the hash of the saved text.
pub type Base = (Option<String>, String);

/// What to keep for the editor now. `None` clears. While the editor is in conflict `held` is the
/// base the text was typed on, and it stays the base; otherwise the current saved rules are.
pub fn next_draft(
    user: &str,
    text: &str,
    saved: &str,
    etag: &Option<String>,
    held: Option<&Base>,
) -> Option<Draft> {
    if text == saved {
        return None;
    }
    let (base_etag, base_hash) = match held {
        Some((e, h)) => (e.clone(), h.clone()),
        None => (etag.clone(), hash_text(saved)),
    };
    Some(Draft {
        user: user.to_string(),
        base_etag,
        base_hash,
        text: text.to_string(),
    })
}

fn store() -> Option<web_sys::Storage> {
    web_sys::window()?.session_storage().ok()?
}

pub fn load(user: &str) -> Option<Draft> {
    decode(&store()?.get_item(&key_for(user)).ok()??, user)
}

pub fn save(d: &Draft) {
    if let Some(st) = store() {
        let _ = st.set_item(&key_for(&d.user), &encode(d));
    }
}

pub fn clear(user: &str) {
    if let Some(st) = store() {
        let _ = st.remove_item(&key_for(user));
    }
}

/// Drop every draft (any account, and the old shared key): the session is over.
pub fn clear_all() {
    let Some(st) = store() else { return };
    let n = st.length().unwrap_or(0);
    let keys: Vec<String> = (0..n)
        .filter_map(|i| st.key(i).ok().flatten())
        .filter(|k| k.starts_with(PREFIX))
        .collect();
    for k in keys {
        let _ = st.remove_item(&k);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn draft(base: &str, tag: &str, text: &str) -> Draft {
        Draft {
            user: "u1".into(),
            base_etag: Some(tag.into()),
            base_hash: hash_text(base),
            text: text.into(),
        }
    }

    #[test]
    fn a_draft_on_the_same_saved_rules_is_restored() {
        let d = draft("||a^\n", "\"1\"", "||a^\n||b^\n");
        assert_eq!(
            judge(Some(d), &Some("\"1\"".into()), "||a^\n"),
            Restore::Restored("||a^\n||b^\n".into())
        );
    }

    #[test]
    fn a_draft_over_older_rules_is_stale_not_restored() {
        let d = draft("||a^\n", "\"1\"", "||a^\n||b^\n");
        // Someone saved in between: new ETag and new text.
        assert_eq!(
            judge(Some(d.clone()), &Some("\"2\"".into()), "||c^\n"),
            Restore::Stale("||a^\n||b^\n".into())
        );
        // Same ETag but different text (or the reverse) is stale too.
        assert!(matches!(
            judge(Some(d.clone()), &Some("\"1\"".into()), "||c^\n"),
            Restore::Stale(_)
        ));
        assert!(matches!(
            judge(Some(d), &Some("\"2\"".into()), "||a^\n"),
            Restore::Stale(_)
        ));
    }

    #[test]
    fn nothing_to_restore_when_absent_or_equal_to_the_saved_text() {
        assert_eq!(judge(None, &None, "x"), Restore::Nothing);
        let d = draft("old", "\"1\"", "same");
        assert_eq!(
            judge(Some(d), &Some("\"9\"".into()), "same"),
            Restore::Nothing
        );
    }

    #[test]
    fn keys_are_per_user_and_a_draft_for_another_user_is_refused() {
        assert_ne!(key_for("u1"), key_for("u2"));
        assert!(key_for("u1").starts_with(PREFIX));
        let d = draft("a", "\"1\"", "b");
        let raw = encode(&d);
        assert_eq!(decode(&raw, "u1"), Some(d));
        assert_eq!(decode(&raw, "u2"), None);
        assert_eq!(decode("not json", "u1"), None);
        // The old unkeyed value (plain text) is never read as a draft.
        assert_eq!(decode("||ads^", "u1"), None);
    }

    #[test]
    fn a_draft_kept_during_a_conflict_keeps_its_old_base() {
        let old: Base = (Some("\"1\"".into()), hash_text("old"));
        // The server moved on (saved "new", tag 2) but the text was typed over "old".
        let d = next_draft("u1", "typed", "new", &Some("\"2\"".into()), Some(&old)).unwrap();
        assert_eq!(d.base_etag, Some("\"1\"".into()));
        assert_eq!(d.base_hash, hash_text("old"));
        assert!(matches!(
            judge(Some(d), &Some("\"2\"".into()), "new"),
            Restore::Stale(_)
        ));
        // Without a conflict the current saved rules are the base.
        let d = next_draft("u1", "typed", "new", &Some("\"2\"".into()), None).unwrap();
        assert_eq!(d.base_hash, hash_text("new"));
        assert_eq!(next_draft("u1", "same", "same", &None, Some(&old)), None);
    }

    #[test]
    fn the_hash_tells_texts_apart() {
        assert_eq!(hash_text("a"), hash_text("a"));
        assert_ne!(hash_text("a"), hash_text("b"));
        assert_ne!(hash_text(""), hash_text("a"));
    }
}
