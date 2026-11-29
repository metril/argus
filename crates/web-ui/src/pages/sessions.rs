//! Admin: all sessions and all API tokens.

use std::rc::Rc;

use leptos::prelude::*;

use super::vlist::{Feed, Fetcher, Scroller};

use crate::api::admin::ApiTokenInfo;
use crate::api::auth::SessionInfo;
use crate::api::ApiClient;
use crate::components::{ConfirmButton, Layout, RequireAdmin};
use crate::pages::tokens::scope_tags;
use crate::state::use_app_state;
use crate::utils::{fmt_ago, fmt_datetime, ua_label};

#[component]
pub fn SessionsPage() -> impl IntoView {
    view! { <Layout><h1 class="sr-only">"Sessions & tokens"</h1><RequireAdmin><SessionsInner /></RequireAdmin></Layout> }
}

#[component]
fn SessionsInner() -> impl IntoView {
    let app = use_app_state();
    let reload = RwSignal::new(0u32);

    let sessions_fetch: Fetcher<SessionInfo> = {
        let app = app.clone();
        Rc::new(move |cursor, _| {
            let app = app.clone();
            Box::pin(async move {
                match ApiClient::new()
                    .admin_list_sessions(cursor.as_deref())
                    .await
                {
                    Ok(p) => Ok((p.items, p.next_cursor, p.total)),
                    Err(e) => {
                        app.error(format!("Failed to load sessions: {e}"));
                        Err(e)
                    }
                }
            })
        })
    };
    let tokens_fetch: Fetcher<ApiTokenInfo> = {
        let app = app.clone();
        Rc::new(move |cursor, _| {
            let app = app.clone();
            Box::pin(async move {
                match ApiClient::new().admin_list_tokens(cursor.as_deref()).await {
                    Ok(p) => Ok((p.items, p.next_cursor, p.total)),
                    Err(e) => {
                        app.error(format!("Failed to load tokens: {e}"));
                        Err(e)
                    }
                }
            })
        })
    };
    let sessions = Feed::new(sessions_fetch);
    let tokens = Feed::new(tokens_fetch);
    Effect::new(move |_| {
        reload.track();
        sessions.reload(None, false, None);
        tokens.reload(None, false, None);
    });

    let revoke_session = {
        let app = app.clone();
        move |id: String| {
            let app = app.clone();
            wasm_bindgen_futures::spawn_local(async move {
                match ApiClient::new().admin_revoke_session(&id).await {
                    Ok(_) => {
                        app.success("Session revoked");
                        reload.update(|n| *n += 1);
                    }
                    Err(e) => app.error(e.to_string()),
                }
            });
        }
    };
    let revoke_others = {
        let app = app.clone();
        Callback::new(move |_| {
            let app = app.clone();
            wasm_bindgen_futures::spawn_local(async move {
                let c = ApiClient::new();
                // Every session, not just the ones scrolled into view.
                let mut ids: Vec<String> = Vec::new();
                let mut cursor: Option<String> = None;
                loop {
                    let Ok(p) = c.admin_list_sessions(cursor.as_deref()).await else {
                        app.error("Failed to list sessions");
                        return;
                    };
                    ids.extend(p.items.into_iter().filter(|s| !s.current).map(|s| s.id));
                    match p.next_cursor {
                        Some(n) => cursor = Some(n),
                        None => break,
                    }
                }
                let (mut n, total) = (0, ids.len());
                for id in ids {
                    if c.admin_revoke_session(&id).await.is_ok() {
                        n += 1;
                    }
                }
                if n == total {
                    app.success(format!("{n} sessions revoked"));
                } else {
                    app.error(format!(
                        "{} of {total} sessions failed to revoke",
                        total - n
                    ));
                }
                reload.update(|n| *n += 1);
            });
        })
    };
    let revoke_token = {
        let app = app.clone();
        move |id: String| {
            let app = app.clone();
            wasm_bindgen_futures::spawn_local(async move {
                match ApiClient::new().admin_revoke_token(&id).await {
                    Ok(_) => {
                        app.success("Token revoked");
                        reload.update(|n| *n += 1);
                    }
                    Err(e) => app.error(e.to_string()),
                }
            });
        }
    };

    view! {
        <div class="card">
            <div class="card-h">
                <h3>"Active sessions"</h3><span class="sub">"All users"</span>
                <div class="r"><ConfirmButton no_icon=true label="Revoke all except mine" confirm_label="Sign out others?" on_confirm=revoke_others /></div>
            </div>
            <Scroller feed=sessions class="tbl-wrap">
                <table class="tbl rc" role="table">
                    <thead role="rowgroup"><tr role="row"><th role="columnheader">"User"</th><th role="columnheader">"Device"</th><th role="columnheader">"IP"</th><th role="columnheader">"Signed in"</th><th role="columnheader">"Last active"</th><th role="columnheader"></th></tr></thead>
                    <tbody role="rowgroup">
                        <For each=move || sessions.items.get() key=|s| s.id.clone() children={
                            let revoke = revoke_session.clone();
                            move |s| {
                                let id = s.id.clone();
                                let revoke = revoke.clone();
                                view! {
                                    <tr role="row">
                                        <td role="cell">{s.username.clone()}{s.current.then(|| view! { <span class="badge sfx">"this session"</span> })}</td>
                                        <td role="cell" data-label="Device"><span class="ua" title=s.user_agent.clone().unwrap_or_default()>{s.user_agent.as_deref().map(ua_label).unwrap_or_else(|| "Unknown".into())}</span></td>
                                        <td role="cell" class="mono" data-label="IP">{s.ip_address.clone().unwrap_or_default()}</td>
                                        <td role="cell" class="num" data-label="Signed in">{fmt_datetime(&s.created_at)}</td>
                                        <td role="cell" class="num" data-label="Last active">{fmt_ago(&s.last_activity)}</td>
                                        <td role="cell" class="r">{if s.current {
                                            view! { <span class="dim">"current"</span> }.into_any()
                                        } else {
                                            view! { <ConfirmButton no_icon=true label="Revoke" confirm_label="Revoke session?" on_confirm=Callback::new(move |_| revoke(id.clone())) /> }.into_any()
                                        }}</td>
                                    </tr>
                                }
                            }
                        } />
                    </tbody>
                </table>
                <Show when=move || sessions.items.with(|v| v.is_empty())><div class="empty"><b>"No sessions"</b></div></Show>
            </Scroller>
        </div>
        <div class="card">
            <div class="card-h"><h3>"API tokens"</h3><span class="sub">"All users"</span></div>
            <Scroller feed=tokens class="tbl-wrap">
                <table class="tbl rc" role="table">
                    <thead role="rowgroup"><tr role="row"><th role="columnheader">"Name"</th><th role="columnheader">"Owner"</th><th role="columnheader">"Scopes"</th><th role="columnheader">"Last used"</th><th role="columnheader">"Expires"</th><th role="columnheader"></th></tr></thead>
                    <tbody role="rowgroup">
                        <For each=move || tokens.items.get() key=|t| format!("{}{}", t.id, t.revoked) children={
                            let revoke = revoke_token.clone();
                            move |t| {
                                let id = t.id.clone();
                                let revoke = revoke.clone();
                                view! {
                                    <tr role="row">
                                        <td role="cell">{t.name.clone()}</td>
                                        <td role="cell" data-label="Owner">{t.created_by_name.clone()}</td>
                                        <td role="cell" class="wrapc" data-label="Scopes">{scope_tags(&t.scopes)}</td>
                                        <td role="cell" class="num" data-label="Last used">{t.last_used_at.as_deref().map(fmt_ago).unwrap_or_else(|| "never".into())}</td>
                                        <td role="cell" class="num" data-label="Expires">{t.expires_at.as_deref().map(fmt_datetime).unwrap_or_else(|| "never".into())}</td>
                                        <td role="cell" class="r">{if t.revoked {
                                            view! { <span class="dim">"revoked"</span> }.into_any()
                                        } else {
                                            view! { <ConfirmButton no_icon=true label="Revoke" confirm_label="Revoke session?" on_confirm=Callback::new(move |_| revoke(id.clone())) /> }.into_any()
                                        }}</td>
                                    </tr>
                                }
                            }
                        } />
                    </tbody>
                </table>
                <Show when=move || tokens.items.with(|v| v.is_empty())><div class="empty"><b>"No tokens"</b></div></Show>
            </Scroller>
        </div>
    }
}
