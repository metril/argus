# API

Everything is under `/api/v1`. The machine-readable spec is served at
`/api/v1/openapi.json` (a committed snapshot lives in `docs/openapi.json`) and an interactive
reference at `/api/v1/docs`. The spec is generated from the same declarations that register the
routes, and tests fail if the snapshot, the route table or the scope declarations drift.

## Authentication

- **API token** (scripts, integrations): `Authorization: Bearer abk_<id>_<secret>`.
- **Session cookie** (the web UI): `POST /auth/login` sets `access_token` / `refresh_token`
  (httpOnly) and a readable `csrf_token` cookie. Unsafe methods (POST, PUT, PATCH, DELETE) must
  echo it in an `X-CSRF-Token` header; Bearer requests are exempt.

The first account is created with `POST /auth/register` and becomes the administrator;
registration then closes and administrators add accounts with `POST /users`.

### Creating a token

```
curl -X POST http://host:3000/api/v1/tokens \
  -H 'Content-Type: application/json' -H 'X-CSRF-Token: <csrf_token cookie>' \
  --cookie 'access_token=<jwt>' \
  -d '{"name":"ci","scopes":["lists:read","stats:read"],"expires_in_days":90}'
```

The response contains `secret` exactly once; only a digest is stored. A token can never hold a
scope its creator lacks, and its power shrinks if the creator is demoted or disabled. Revoking
(`DELETE /tokens/{id}`) takes effect on the next request. Optional `profiles` restricts a token to
the given profile ids (see "Profiles, devices and restricted tokens").

Expiry: `expires_in_days` (1 to 3650) or `expires_at` (RFC 3339, must be in the future), not both;
omit both for a token that never expires. Optional `purpose` (`extension`, `monitoring`, `script`,
`full`, `read_only`, `custom`; default `custom`) is a label for the UI and grants nothing. Profile ids
must exist. Token info carries `purpose`, `secret_hint` (token id and the last four characters,
never enough to rebuild the secret), `last_used_at`, `last_used_addr`, `updated_at` and, while an
old secret is still accepted, `prev_valid_until`.

### Editing and regenerating

`PATCH /tokens/{id}` (`tokens:self`; `PATCH /admin/tokens/{id}` with `tokens:admin`) changes
`name`, `scopes`, `profiles` (or `clear_profiles`), `purpose` and expiry (`expires_in_days`,
`expires_at` or `never_expires`; one of them). Absent fields stay. Scopes and profiles are checked
like on creation: the caller must hold every scope it adds and cannot widen the profile
restriction, so a token can be narrowed but never widened beyond what the caller holds. Scopes the
token already has may stay in a `scopes` list even when the caller no longer holds them (an owner
who lost a role can still rename or narrow the token); adding one they do not hold is 403
`scope_escalation`.

`POST /tokens/{id}/regenerate` `{grace_secs?}` (0 to 604800, default 0) issues a new secret for the
same token id and settings and returns it once. The old secret keeps working for `grace_secs`, then
stops. Revoking the token ends both secrets. Both calls are audited.

A token (not a session) calling these routes can act only on a token whose scopes, unknown scopes
and profile restriction are within its own (403 `token_outside_grant`), and cannot give a token a
lifetime beyond its own (403 `expiry_outside_grant`; `never_expires` is refused when the caller
expires). An expired token cannot be edited (409 `token_expired`); regenerate it with a new expiry
(`expires_in_days`, `expires_at` or `never_expires`, required for an expired token and optional on
a live one, where it replaces the expiry). A revoked token cannot be revived.

Compatibility: stored tokens that carry the new `bypass:site` scope are not readable by releases
before this one (an older release skips a record with an unknown scope, so the token disappears
from its list and can no longer be revoked there). From this release on, scope names the release
does not know are kept verbatim (`unknown_scopes` in the token info), grant nothing, and the token
still loads, lists and can be revoked.

### Browser extension sign-in

`POST /auth/extension-token` `{username, password, browser, replace_token_id?}` checks the
credentials like login (same rate limit, no session, no cookies) and returns
`{token, token_id, user}`: a never-expiring token named `Extension · {browser}` with exactly
`userscripts:bridge`, `rules:site`, `rules:ext`, `bypass:site`, `logs:read` and `stats:read`. 401 for wrong credentials, 403 `insufficient_role` when the
role lacks either scope. `replace_token_id` revokes that token if it is the caller's own (anyone
else's id is ignored). `DELETE /tokens/self` lets any API token revoke itself (400 for a cookie
session). Both routes accept extension origins (CORS); `GET /downloads/extension/chrome` adds an
`argus.json` with this server's address to the zip.

## Scopes

Every route declares the one scope it requires; routes without a declaration are denied. Roles are
bundles of scopes (table below), so a session's permissions are its role's scopes.

<!-- scopes:start -->
| Scope | Viewer | User | Admin | Description |
|---|---|---|---|---|
| `lists:read` | yes | yes | yes | View filter lists, their status and the update schedule. |
| `lists:write` | - | yes | yes | Add, edit, remove and refresh filter lists; change the update schedule. |
| `rules:read` | yes | yes | yes | Read custom rules; validate rules and test URLs against the engine (no changes). |
| `rules:write` | - | yes | yes | Replace the custom rules. |
| `rules:site` | - | yes | yes | Switch ad blocking off or on for a single site (a document exception in the custom rules), or flip a per-site switch (pop-ups, scripts, web fonts, element hiding) for one site; nothing else in the rules. |
| `rules:ext` | - | yes | yes | Add or remove one custom rule at a time through the browser extension (a single validated line); nothing else in the rules. |
| `bypass:site` | - | yes | yes | Stop Argus decrypting a single site (a no-decrypt bypass entry made through the browser extension); nothing else in the bypass lists. A profile-restricted token can only read it, unless it includes the default profile. |
| `engine:reload` | - | - | yes | Trigger a rebuild of the blocking engine. |
| `stats:read` | yes | yes | yes | Read blocking, proxy and engine statistics. |
| `logs:read` | - | yes | yes | Read the request log, live and recent (full browsing history of every client the token may see). |
| `stats:reset` | - | - | yes | Reset blocking statistics. |
| `config:read` | yes | yes | yes | Read the proxy configuration. |
| `config:write` | - | - | yes | Change or reload the proxy configuration. |
| `ca:read` | yes | yes | yes | Read CA certificate details (fingerprint, expiry, subject). |
| `ca:admin` | - | - | yes | Manage the CA certificate (reserved). |
| `scripts:read` | yes | yes | yes | View userscripts and their source. |
| `scripts:write` | - | yes | yes | Install, update, enable, disable and remove userscripts; view and clear their stored values. |
| `userscripts:bridge` | - | yes | yes | Connect the browser extension to userscripts: list and trigger a page's menu commands, and let approved scripts use this browser's logins. |
| `policy:read` | yes | yes | yes | View script policy rules, explanations, temporary permissions and blocked-source reports. |
| `policy:write` | - | yes | yes | Change script policy settings, rules and temporary permissions; import policy. |
| `profiles:read` | yes | yes | yes | List and view filtering profiles (lists and overlay rules) the token may access. |
| `profiles:write` | - | - | yes | Create, edit and delete filtering profiles. |
| `devices:read` | yes | yes | yes | List and view devices (profile, addresses, token state; never the token). |
| `devices:write` | - | - | yes | Create, edit and delete devices; issue and revoke device tokens. |
| `users:read` | - | - | yes | List and view user accounts. |
| `users:admin` | - | - | yes | Create, update, disable and delete user accounts. |
| `tokens:self` | - | yes | yes | Create, list and revoke your own API tokens. |
| `tokens:admin` | - | - | yes | List and revoke any user's API tokens. |
| `sessions:self` | yes | yes | yes | Log out, change your password, list and revoke your own sessions. |
| `sessions:admin` | - | - | yes | List and revoke any user's sessions. |
| `audit:read` | - | - | yes | Read the audit log. |
| `system:read` | yes | yes | yes | Read system status and metrics (JSON and Prometheus). |
<!-- scopes:end -->

## Errors

Every failure uses one envelope with a stable `code`:

```json
{ "error": { "code": "validation_failed", "message": "Request validation failed",
             "details": [ { "field": "username", "code": "length", "message": "..." } ] } }
```

Codes: `unauthorized` (401), `forbidden`, `insufficient_scope`, `scope_escalation`, `csrf_failed`
(403), `not_found` (404), `already_exists`, `last_admin`, `registration_closed` (409/403),
`validation_failed`, `invalid_body`, `invalid_query`, `bad_request`, `invalid_fetch_url`,
`fetch_destination_not_allowed` (400; a list URL that is not http(s) or points at a private,
loopback or link-local destination, see the README's fetch policy),
`precondition_failed` (412), `precondition_required` (428), `rate_limited` (429),
`internal_error` (500). Responses carry an `X-Request-Id` (a client-supplied one is echoed).

## Pagination

Every list endpoint takes `?page=1&limit=50` (limit 1..=200) and returns
`{ "items": [...], "total": n, "page": 1, "limit": 50, "has_more": false }`.
Prefer cursor paging: pass the response's `next_cursor` back as `?cursor=` (absent on the last
page). A cursor stays correct while rows are added or removed between requests; `page` is the
older offset form of the same list. Cursor-paged lists: users, sessions, tokens, profiles
(`q`), devices, site and source rules, bypass entries and category hosts, filter lists,
`/rules/ext` (`q`, `list`, `kind`), audit (`actor`, `action`, `q`, `since`, `outcome`;
newest first) and a userscript's storage (`q`, with `total`).

Details: `/rules/ext` cursors name the engine build; after a rebuild the old cursor gets `409`
`ext_rules_changed` and the client restarts from the first page. Audit `total` is exact for an
unfiltered query and otherwise a lower bound taken on the first page; pages fetched with a
cursor repeat that first-page value. An audit page may be short or empty yet still carry
`next_cursor` when the scan budget ran out; keep following it. Bypass hosts and userscript
storage accept `limit` up to 1000 (defaults 200 and 1000, so clients that send neither see
what they always did); other lists cap at 200.

## Concurrency control

`GET /config` and `GET /rules/custom` return an `ETag`; the matching `PUT` requires it in
`If-Match` (`428` if absent, `412` if stale).

## Rate limits and CORS

A request with valid credentials (session cookie, API token, extension token) counts only
against its own bucket, whatever address it comes from: per API token for tokens, per user for
sessions (default 1000 a minute each). A token used from another address is therefore limited by
its own bucket, not the address's, and several signed-in clients behind one address do not slow
each other down. Requests without valid credentials (public routes, a wrong or expired token or
cookie, a bad CSRF token still counts as the principal's) count against the client IP's limit
(default 100 a minute), with a stricter per-IP limit for login, register, refresh and
extension-token. While an address's limit is exhausted, credentials that are not even shaped like
ours are refused without being checked; well-formed ones still are, so valid clients keep working.
The web UI's own files (`GET`/`HEAD` outside `/api/`) do not count against the IP limit. Every
`429` carries `Retry-After` (seconds) and `X-RateLimit-Scope` (`global`, `ip`, `auth` or
`principal`: the bucket that refused). The web UI and the extension send nothing until
`Retry-After` has passed after a `principal`, `global` or unnamed `429`; an `ip` or `auth` one does
not pause a signed-in client, and the web UI never holds `/auth/*` calls.
`X-Forwarded-For` is honored only from `trusted_proxies`. CORS is same-origin only
unless `cors_origins` lists allowed origins. Session cookies get `Secure` per `webui.cookie_secure`
(`auto` by default: only when a trusted proxy reports `X-Forwarded-Proto: https`).

Failed logins are indistinguishable (same status, body and bcrypt work) whether the user is unknown,
disabled or the password is wrong.

## Lists, reports and the engine

- `POST /lists`, `PUT /lists/{id}`: besides `name`, `url`, `enabled`, accept `format` (`auto` by
  default; see the README's format table), `allowlist` and `trusted` (default false). A trusted
  list's `$replace`, `$urltransform`, `#%#`, snippet and unknown-scriptlet rules are active; for
  other lists they are dropped at build time. Changing `trusted` needs `lists:write` like every
  list edit and is recorded as its own audit entry (route `/api/v1/lists/{id}#trusted=<bool>`);
  it triggers a rebuild (trust is part of the engine cache key). Every list DTO carries `trusted`.
- `GET /engine/status`: besides the build state it reports `scriptlet_resources` (resources
  served) and `scriptlet_resources_dropped` (name and reason of each resource of the library that
  failed validation and is not served: syntax error, unresolved dependency). Scriptlets that
  `requiresTrust` (uBO's `trusted-*`) only run for rules of trusted lists.
- `GET /lists` rows also carry `invalid_count` (conversion errors + rejected + invalid extended
  rules of the last build) and `needs_trust_count` (extended rules left off because the list is
  not trusted), taken from the stored report (0 until a build has seen the list).
- `POST /lists` and `POST /lists/catalogue/{id}` log a trust grant in the audit log (as
  `PUT /lists/{id}` and a collection apply do) when the new list is trusted.
- `POST /rules/test` uses the live decision (IP lists, the domain set, then the engine), without
  touching statistics, and returns `list_id` / `list_name` of the list that owns the matching rule
  or exception when known; both need `lists:read` (a caller with only `rules:read` gets them as
  null). `protection_off` is true while protection is switched off: nothing is blocked then,
  whatever the rules say. Without `source_url` the request is tested as loaded from its own site,
  so `$third-party` rules do not match.
- `GET /lists/{id}/report`, `GET /rules/custom/report`: `ListReport` of the last build (detected
  format, network/cosmetic/ext/skipped/deduped/rejected counts, first parse issues, header metadata,
  content SHA). `conversion_errors` (lines that are not rules) and `rejected` (rules the engine's
  compiler refused) are separate; `error_count` is their deprecated sum. Each `issues` entry has
  the source `line` (the `!#include` line for included rules), the `rule` text, the `reason` and
  the `stage` (`conversion` or `compile`). `ext_states` splits the extended rules by what the
  extended-rule index made of them (`ext_enforced`, `ext_unsupported`, `ext_invalid`,
  `ext_needs_trust` are the usual four). `redundant_count` (`deduped + compressed`) and
  `redundant` say a list adds nothing of its own. `attention` is set only by invalid rules
  (conversion errors, compiler rejections, malformed extended rules) reaching 1% of the list's
  rules, rounded up, at least one; unsupported, not-enforced and needs-trust rules are counted
  apart and never set it; the list feed's `attention` also covers a failed fetch and a stale or never fetched list.
- `GET /lists/{id}/lines?status=&q=&cursor=&limit=&profile=` (and `GET /rules/custom/lines`, which
  needs `rules:read` like `GET /rules/custom`): every source line of the list's cached text with
  the build's verdict: `comment`, `inactive` (false `!#if` branch),
  `network`, `cosmetic`, `extended` (with `kind`, `state`, `reason`; AdGuard Home DNS rules are kind `dns`, state `enforced` or `not_applicable`), `duplicate` / `covered`
  (with the `list` that already provides it), `disabled` (a domain rule a `$badfilter` rule switches off; for engine rules the build keeps no
  per-rule record of `$badfilter`, so those show as `network`), `unsupported`, `invalid` (with
  `stage`). A line in an `!#if env_firefox`-style branch that holds for some browsers only has
  `variant` (`firefox, safari-mobile`); lines of a false branch for every browser are `inactive`. `$popup` and `$popunder` rules report the extended state `enforced` only while an
  extension session is connected: with none, `state` is `needs_extension`, and a `$popunder` rule
  reads `turned_off` while `close_popups` (`PUT /config`, default true) is off. These two states
  are shown on the line only; the `status` filter and `counts` keep the build's `enforced`.
  `profile` judges against that profile's engine and list set (its own rules for the
  custom route). `q` is at most 256 characters. Extended rules are judged per list. Line numbers
  are source lines; an `!#include`'s rules carry the include line. `status` is a comma-separated
  set (the names above, extended-rule states, or the groups `issues`, `applied`, `ignored`), `q` a
  case-insensitive substring of the rule. `counts` covers the whole list whatever the filter.
  A list that is disabled or changed since the last build is judged on its own (`in_build`
  false). The cursor names the build and the text; a stale one gets `409 lines_changed`.
  Seeking, for lists of any size: `from_line=<n>` starts at the first matching record at or after
  source line n, `offset=<k>` at the k-th matching record (use one of `cursor`, `from_line`,
  `offset`; `from_line` is at least 1). Every page carries `offset` (the position of its first
  item among the `total` matches), `next_cursor` (more after it) and `prev_cursor` (more before
  it; pass it as `cursor` to page upwards), so a viewer can hold a few pages and drop the rest.
  A `duplicate` repeated inside its own list has `of_line`, the source line of the first copy.
- `GET /engine/build`: `BuildSummary` with the build state (`idle`, `fetching`, `compiling`,
  `failed` with the error; a failed build leaves the previous engine serving), last build duration
  and time, domain-set size and handed-off rule counts per kind. `ext_stats` reports what the
  extended-rule index did with them: per kind `parsed`, `active`, `dropped_untrusted`,
  `unsupported`, `parse_errors`, `badfiltered`; `dropped_untrusted_by_list`; the first parse
  `issues` and how many more were `issues_truncated`.
- `GET /lists/catalogue`, `POST /lists/catalogue/{id}`: browse the signed argus-lists catalogue
  and add an entry as an enabled list. It is the verified release, or the signed snapshot shipped
  with the binary until one has loaded; nothing is compiled in. The response is an object
  `{source, version, fetched_at, entries}`; each entry carries `description`, `homepage`,
  `region`, `noncommercial`, `licence_note`, `trusted`, `default_enabled` (recommended: installed
  once on a fresh install) and `installed`. Every list, including seeded ones, can be removed with
  `DELETE /lists/{id}` and is not added back.
- `GET /rules/ext?kind=`: paginated read-only listing of handed-off rules, each with its source
  `list` and `state`: `active`, `dropped_untrusted`, `unsupported` (with `reason`), `invalid`,
  `badfiltered`, `badfilter`, or `unknown` while a rebuild is being installed. A rule with a
  regular expression that uses look-around or a back-reference also carries `regex_engine`
  (`backtracking`: it runs on a step-limited engine) and `limit_trips`: how often a match was given
  up at the step limit since the build (each counts as "no match", so the rule does not act).
- `POST /rules/validate`: `{rules, format?, allowlist?, trusted?}` runs the same classifier as
  `/lists/{id}/lines`, standalone, so each line gets the verdict a build would give it
  (`!#if` branches, duplicates among the lines and trust included): `translated`, `accepted`,
  `handed_off` (with its `state`), `duplicate`, `skipped` or `rejected`. `trusted` defaults to
  false; pass `true` to judge the custom rules, which are built trusted.

## Per-site no-decrypt (browser extension)

`GET|PUT|DELETE /bypass/sites/{host}` back the extension's "Don't decrypt this site". Each needs
`bypass:site` or `config:write` (`config:read` alone is refused with 403 `insufficient_scope`). The
bypass list is global, so a profile-restricted token may only `GET`; `PUT` and `DELETE` give 403
`profile_restricted` unless its profiles include the default profile `0`. `bypass:site` opens
nothing else in the bypass list. At most 1000 extension entries exist: past that, `PUT` is `409`
`site_bypass_limit` (remove entries on the Bypass page).

- The host is normalised (lowercase, trailing dot dropped, IDNA to ASCII) and must be a registrable
  host name or an IP address: no scheme, port, path, wildcard or empty label, no single label or
  public suffix, no loopback, link-local, `localhost`, `.local`, `.internal` or `.arpa`, and not
  Argus's own host. Anything else is `400`.
- `GET` answers `{host, bypassed, mode, source, name, removable, ev_auto_tunnel}`. `source` is
  `extension`, `manual`, `category` (`name` is its title), `subscription` (its name), `failsafe`
  (the Argus lists have not loaded: HTTPS is tunnelled) or `none`. It is the lookup the proxy uses
  for that host. Extended Validation sites are tunnelled on top of this when `ev_auto_tunnel` is
  on; the certificate is only known at connection time.
- `PUT` adds a `no_decrypt` entry with source `extension` for exactly that host. A plain entry does
  not cover subdomains (`*.host` does, and is not made here). Idempotent; a host something else
  already bypasses gets no duplicate and the current state is returned.
- `DELETE` removes only that extension entry (200 with the state afterwards, also when there is
  none). If a manual entry, subscription or category is what bypasses the host: `409`
  `not_extension_entry`.
- Changes apply live like `/bypass/entries`; open connections are not dropped. They are audited
  (actor, token, host as target), and the entry's note names who added it.

## Traffic

`GET /stats/traffic?group=device|host&device=<id>&limit=&sort=rate|down|up` reports bytes counted on
the client-facing socket (TLS and HTTP framing included) per device and host, with smoothed up and
down rates (about 3 s time constant, refreshed every `interval_ms`, so poll every 1 to 2 s). Needs
`stats:read`. Per-host figures are browsing history, so `top_hosts` and `group=host` also need
`logs:read`: without it `top_hosts` is empty, `hosts_visible` is `false` and `group=host` answers 403
`insufficient_scope`. A profile-restricted token sees only the devices of its own profiles (and
totals over those). A device id is `i:<address>` for an address that is not a registered device,
`t:<first 12 hex characters of the device token digest>` or `x:<extension token id>` (one row per
bridge token, whatever the browser's reconnects). Hosts are lowercase, without port or trailing
dot; names that are not valid hostnames or IP literals count as `(invalid)`, and hosts beyond the
per-device and overall caps fold into `(other hosts)`, so totals stay exact. Nothing is persisted:
counters restart with the proxy. `POST /stats/traffic/reset` (`stats:reset`, not available to a
profile-restricted token) clears them. `GET /stats/proxy` and `/system/metrics` report the same totals as
`requests.bytes_received` (from clients) and `requests.bytes_sent` (to clients); these were always 0
before and are now real. They reset with the traffic counters.

The response also carries `since` / `since_ms` (when the counters started or were last reset),
`totals.up_rate` / `totals.down_rate` (the current rates over every device the caller may see,
not only the returned `limit` rows) and, on each `top_hosts` entry, a `handling` split like the
host rows have. The reset is audited like every other write (`POST /stats/traffic/reset`, scope
`stats:reset`, actor and token).

## Recently blocked requests

`GET /stats/blocked/recent` reads the engine's bounded ring (newest first, paginated) and filters by
`client` (profile label), `host` (host or subdomains) and `list_id`. Entries carry the URL, source
host, request type, matched rule, list id (for domain-set hits) and client label. Requires
`stats:read`. URLs are stored without their query string and fragment unless
`adblock.recent_blocked_keep_query` is set. The ring size is `request_log_capacity` in
`GET /config` / `PUT /config` (100 to 500000, default 1000; about 1 KB per entry in each of the two
rings). A change applies at once, keeps the newest entries when it shrinks and does not disturb
live streams. `GET /system/metrics` also reports `storage`
(`deferred_dropped`, `deferred_failed`, `deferred_queued`) for the background database writer.

## Userscripts

Routes take `?profile=<id>` (default `0`). Writes are audited.

| Method and path | Scope | Purpose |
|---|---|---|
| `GET /userscripts`, `GET /userscripts/{id}`, `/source`, `/stats` | `scripts:read` | List, inspect, source, counters. |
| `POST /userscripts` | `scripts:write` | Install directly from `source` (no dependencies fetched, no `@connect *` approval). |
| `POST /userscripts/plan` | `scripts:write` | Body `{source}` or `{url}`: parse, fetch `@require`/`@resource` (integrity hashes verified, size capped, control-plane fetch policy) and return a plan summary with `plan_id` (grants, connect, matches, `broad_match`, `connect_all`, capability flags, warnings, dependencies, `already_installed`). Plans live 15 min in memory (max 32). |
| `POST /userscripts/plan/{plan_id}/confirm` | `scripts:write` | Body `{allow_connect_all?, browser_cookies?, enable?}` installs the plan (201). `allow_connect_all` only for scripts declaring `@connect *`; `browser_cookies` (use the browser's logins through the extension) only for scripts with a network or cookie grant. 404 unknown/expired plan, 409 already installed. |
| `POST /userscripts/{id}/check-update` | `scripts:write` | Body `{apply?}`. Fetches the update URL; result `up_to_date`, `updated` (only with `apply`, and only if the update does not widen `@match`/`@connect`/`@grant`) or `pending_approval` (stored on the script, returned with its diff). |
| `POST /userscripts/{id}/update/approve` | `scripts:write` | Apply the pending update (`{allow_connect_all?, browser_cookies?}`). |
| `POST /userscripts/{id}/approve` | `scripts:write` | Approve an imported script (`{allow_connect_all?, browser_cookies?}`); both flags only while it awaits approval (`409 not_pending_approval` otherwise). |
| `DELETE /userscripts/{id}/update` | `scripts:write` | Discard the pending update. |
| `GET /userscripts/{id}/storage` | `scripts:write` | Stored GM values: `used_bytes`, `quota_bytes`, per value name, size and 200-char preview. |
| `DELETE /userscripts/{id}/storage`, `/storage/{name}` | `scripts:write` | Clear all values or one. |
| `GET /userscripts/export?values=` | `scripts:read` | JSON bundle `argus-userscripts-v1` (sources, enabled, `@connect *` approval, fetched dependencies). `values=true` adds stored values, which may hold secrets, and needs `scripts:write`. JSON only (no zip). |
| `POST /userscripts/import` | `scripts:write` | Import a bundle (max 16 MiB), `on_conflict` `skip` (default) or `replace`; per-script results `{id,name,status,error?}`. |

Config (`[userscripts]`): `update_check_interval_hours` (0 = off, default) schedules checks of every
script with an update URL; `auto_apply_updates` (default false) applies found updates only when they
do not widen `@match`/`@connect`/`@grant`. Installing from a `.user.js` URL is `POST /userscripts/plan`
with `url`; there is no proxy interception.

## Extension bridge

Used by the browser extension (`docs/USERSCRIPT-PROTOCOL.md` section 8). `/ext/menu*` need a token
(not a cookie login) with `userscripts:bridge` and the header `X-Argus-Session: <sid>` of one of
that token's live channel sessions; the document must be bound to that session. A profile-restricted
token may use them: the binding already limits it to its profiles.

| Method and path | Scope | Purpose |
|---|---|---|
| `GET /ext/channel` | public at HTTP level | WebSocket; the first frame `{"t":"hello","token","v":1}` authenticates (token with `userscripts:bridge`). Only from an extension origin. 503 without a bridge. |
| `GET /ext/menu?mdoc=` | `userscripts:bridge` | Menu commands of a bound document, and host grants its scripts wait for. 403 `ext_session_required` / `ext_document_not_bound`, 404 unknown document. |
| `GET /ext/log?since=` | `logs:read` | The calling session's requests (blocks and allowed, full URL with query, type, first/third party, outcome `blocked`/`allowed`/`redirected`/`modified`/`aborted`, rule, list id and name, page host), oldest first, entries after `since`; `{next, entries}`. Needs `X-Argus-Session`; another session's requests are never returned. Newest 1000 kept per session. |
| `GET /ext/cookies/provenance?since=&host=&limit=` | `logs:read` | Where the calling session's cookies came from, oldest first: for each `Set-Cookie` of its traffic (every one in a response, redirects, 304s, subresources and fetches included) the cookie name, the response's host and path (no query), the page host and whether the response is third-party to it, the attributes as the server sent them (`domain`, `path`, `secure`, `http_only`, `same_site`, `max_age`, `expires` in seconds since the epoch, `partitioned`), the `__Host-`/`__Secure-` prefix and whether it is satisfied, and the effect: `set` (passed through), `changed` (a `$cookie` rule changed attributes: `changes` lists attribute, old and new, and for each the `rule`, `list_id`, `list_name` and `user_rule` of the rule whose value was applied), `stripped` (a rule removed it) or `blocked_send` (a rule kept the cookie out of a request). `rule`, `list_id`, `list_name` and `user_rule` name the rule (for a changed cookie, the first changed attribute's). The extension's "open rule" link targets the web UI at `/filters/<list_id>?q=<rule text, URL-encoded>`. A cookie in a request `Cookie` header that has no `=` is reported with the name `""`. `{enabled, records, next_since, more}`: `since` is a record `seq` (a process-wide, increasing number): pass the last `next_since`, and keep asking while `more`; a `host` filter returns that site's records (registrable domain and subdomains) and still advances `next_since`; `limit` is 1 to 500 (default 500). While the setting `cookie_provenance` is off the answer is `200 {enabled:false}`. Needs `X-Argus-Session`; another session's records are never returned. **Privacy:** only names and attributes are recorded; a cookie value is dropped while the header is parsed and is never stored, logged or returned. Records exist only for browsers using the Argus extension, only while the setting is on, in memory (newest 3000 per session), and are dropped when the session ends, the proxy restarts or the setting is turned off. |
| `GET /ext/profile` | `rules:site` | The profile this browser's traffic is filtered with, for the popup's per-site switches: `{profile, name, how}` (`profile` is a decimal id, null when it cannot be told). `how`: `pinned` (the session's token pins one profile and a proxy connection is bound to the session right now, so its traffic is filtered with it; once the last such connection closes the answer is `seen` or `unknown` again), `seen` (every document of the session resolved to it since the devices last changed), `only` (Argus has only the default profile), `ambiguous` (documents resolved to different profiles) or `unknown` (a token's profile restriction alone is never taken for the profile in use). Optional `X-Argus-Session`; an unknown session counts as none. A restricted token is never told a profile it may not use. |
| `POST /ext/rules` | `rules:ext` | Body `{op:"add"\|"remove", rule}`: one network rule line (at most 2 KB) or one plain element-hiding rule `domain##selector` (at most 1 KB; registrable domains, no procedural/extended syntax, exceptions or scriptlets; a rule for all sites needs an id, class or attribute value in the selector); no comments, includes, preprocessor, scriptlet, `$replace`/`$csp` rules appended to or removed from the custom rules; audited, rebuilds the engine; `{rule_count, changed}`. Opens nothing else in the rules. |
| `GET /ext/rules?site=` | `rules:ext` | The custom rules that mention the site; `{site, rules}`. |
| `POST /ext/menu/trigger` | `userscripts:bridge` | Body `{mdoc,script,cmd}`: queue a synced command for the page and wait up to 3 s for a poll to take it; `{delivered}` is true only when one of the page's polls took it. Otherwise the command is taken back out of the queue (it never runs later). |

## Script policy and the in-page panel

Routes under `/api/v1/policy` (scopes `policy:read` / `policy:write`); see `docs/SCRIPT-POLICY.md`
for the model. Routes take `?profile=<id>` (default `0`) and writes are audited.

| Method and path | Scope | Purpose |
|---|---|---|
| `GET`, `PUT /policy/settings` | read / write | Master switch (off by default), global preset, default profile, strip mode, network hints. |
| `GET`, `POST /policy/site-rules`, `PUT`, `DELETE /policy/site-rules/{id}` | read / write | Per-site presets. |
| `GET`, `POST /policy/source-rules`, `PUT`, `DELETE /policy/source-rules/{id}` | read / write | Per-page source allow/deny rules (the matrix). |
| `GET`, `POST`, `DELETE /policy/temp`, `DELETE /policy/temp/{id}` | read / write | Temporary grants (TTL, until restart, optionally persisted). |
| `GET /policy/explain?url=`, `POST /policy/preview` | read | The CSP, HTML actions and hints for a URL; before/after for a proposed change. |
| `GET /policy/export`, `POST /policy/import` | read / write | JSON document; temporary grants are not exported. |
| `GET /policy/reports?site=` | read | Blocked sources per page for one-click allow, fed by the proxy's blocks and the browsers' violation reports of the policy the proxy added. |
| `GET`, `PUT /policy/panel` | read / write | In-page panel: `enabled` (per profile, off by default), `hotkey` (default `Alt+Shift+A`; modifiers plus one key, with Alt, Ctrl or Meta), `menu_button` (`off`, `on_demand` default, `always`: corner button for userscript menu commands, independent of `enabled`), `auth` (`pin` default, `session`, `none`), `pin` (4 to 64 characters; write-only, `pin_set` says whether one is set), `clear_pin`. Returns `reserved_host`. |
| `GET /rules/site-exceptions` | `rules:read` | Sites with ad blocking switched off. |
| `GET`, `PUT`, `DELETE /rules/site-exceptions/{site}` | `rules:site` or `rules:write` | Switch ad blocking off or on for a site (a host name, lowercase punycode). Stored as custom rules (`@@$domain=site` plus the sentinel `\|\|adblock.invalid^`), so they appear in `GET /rules/custom`. |

Deployment settings are in `[script_control]` (`panel_enabled`, `panel_host`, `dashboard_url`). The
panel's own endpoints (`/__adblock__/panel/state`, `/__adblock__/pv`, and the reserved host) are
proxy-internal and are not part of this API.

## Profiles, devices and restricted tokens

A profile is a named set of enabled filter lists plus overlay rules; profile `0` is the built-in
`default` profile (the global lists and custom rules), which cannot be renamed or deleted. A
device selects a profile by address or CIDR prefix, or by a device token. Ids are decimal strings.

| Method and path | Scope | Purpose |
|---|---|---|
| `GET`, `POST /profiles` | `profiles:read` / `profiles:write` | List / create (`name`, `description`, `lists`, `rules`). |
| `GET`, `PUT`, `DELETE /profiles/{profile_id}` | read / write | Get / update (omitted fields unchanged) / delete. Delete returns 409 while devices use the profile. |
| `GET`, `POST /devices` | `devices:read` / `devices:write` | List / create (`name`, `profile_id`, `ips`, `tags`). |
| `GET`, `PUT`, `DELETE /devices/{device_id}` | read / write | Get / update name, profile, addresses or tags / delete. A device's `tags` are client tags that DNS rules with `$ctag=` match (`device_phone`, `os_android`, `user_child`, ...; the list is in `docs/PROFILES.md`); an unknown or repeated tag is 400. |
| `POST /devices/{device_id}/token` | `devices:write` | Issue a token (replaces the current one). The response, `201 {"token": ...}` with `Cache-Control: no-store`, is the only place it ever appears. Use it as `http://device:<token>@<proxy-host>:<port>`. |
| `DELETE /devices/{device_id}/token` | `devices:write` | Revoke the token. |

Errors: 400 (malformed id, invalid name, list, address or rules, or the default profile), 403
(restricted token), 404, 409 (duplicate name or address, profile in use). Devices expose only
`has_token` and `token_hint` (last 4 characters); no response, audit entry or log carries a token
or its digest.

**The `profile` parameter.** Script policy (`/policy/*`), userscripts (`/userscripts/*`, including
storage) and `/rules/site-exceptions/*` operate on one profile, chosen with `?profile=<id>`
(default `0`). Site exceptions of a non-default profile edit that profile's overlay rules. A
malformed id is 400, an unknown one 404. A userscript plan can only be confirmed under the profile
it was planned for.

**Restricted tokens.** A token created with `profiles: [...]` can use only those profiles.
Enforcement is one extractor (`ProfileParam`) on every profile-scoped route: another profile, or
the default profile when `0` is not listed, is 403 `profile_forbidden`. Such a token lists only its
profiles and the devices assigned to them, cannot create profiles, and cannot create a device in
or move one to a profile it lacks. It may add an address or prefix to a device only when it lies
inside a range already assigned to a device of its own profiles, and never one that contains or lies
inside another profile's device range (403 `profile_restricted`); it cannot claim unassigned
addresses (which fall to `default`). Nested prefixes (a /32 inside another device's /24; the longest
match wins) are a deliberate feature of unrestricted tokens only; an identical address on two devices
is 409. A token minted by a restricted token inherits its restriction
when none is given and may only narrow it (wider is 403 `scope_escalation`). Global resources are
not profile-scoped, so for restricted tokens: every write is 403 `profile_restricted` (lists,
custom rules, config, engine, stats reset, users, CA, admin routes); reads of lists, config, stats,
system status and CA info are allowed, but `GET /stats/blocked/recent` returns only blocks of the
token's profiles (`client` is the profile id) and `GET /stats/filter` omits `top_blocked_domains`; `GET /rules/custom` needs access to profile `0`; users,
audit and admin reads are refused. Managing the token's own tokens and sessions stays allowed.
