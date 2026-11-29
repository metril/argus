# Per-device profiles

A profile is a named filtering configuration. Devices are mapped to profiles; a device with no
mapping uses the built-in `default` profile.

## What a profile contains

- **Lists**: the filter lists enabled for it (any list in the catalogue, whether or not it is
  enabled globally). Profiles with the same set of lists share one compiled engine.
- **Rules**: custom rules text, compiled as a small overlay checked after the lists. An overlay
  exception beats a list block; an overlay block beats a list allow. Cosmetics are merged from
  both engines: an overlay `site#@#.selector` cancels the list's hide of that selector on that
  site, and an overlay `@@||site^$generichide` stops class/id generic hiding there, including
  the dynamic hiding the page asks for. Limits of the underlying engine: a bare (site-less)
  `#@#.selector` in the overlay only affects the overlay's own rules; an overlay exception does
  not cancel a list's procedural filter (`:has-text`, `:remove()`, ...); `$generichide` cannot
  remove the non-class/id generic selectors already in the list's static stylesheet; and
  `$elemhide` is not supported (in lists or overlay).
- **Userscripts and script policy**: stored under the profile's storage namespace (installed
  scripts, GM values and cookies, site and source rules, temporary grants, panel settings and PIN).
  The namespace is `default` for the default profile and `p<id>` for every other profile. It is
  derived from the profile id, never from its name, so renaming a profile only changes its label.

The `default` profile (id 0) is built in and cannot be edited, renamed or deleted. Its lists and
rules are the global list enablement and global custom rules.

## What is shared

- Statistics and the recent-blocked log are global; block events carry the profile id (restricted
  API tokens see only their own profiles' events, and no domain histogram).
- The adblock master switch is global: turning blocking off turns it off for every profile.
- Downloaded list contents. Lists enabled by any profile are downloaded and refreshed by the
  update schedule, even if they are not enabled globally.
- The global byte budget for GM requests. Concurrent GM request limits are per profile.

## How a device is identified

A device record holds addresses or prefixes and, optionally, a token. Resolution per connection:
a known token wins, then the most specific matching address or prefix, then `default`.

- **Explicit proxy mode**: the client sends the token as the proxy password
  (`Proxy-Authorization: Basic base64(any-user:abd_...)`). The token is read from the `CONNECT`
  request, or from the first request of a plain-HTTP proxy connection, and cannot change later on
  that connection.
- **Transparent mode**: no proxy credentials exist, so the device is identified by its source
  address.

Addresses and prefixes may nest across devices (a /32 inside another device's /24); the longest
match wins. Nesting is deliberate and available to unrestricted tokens and the owner only: a
profile-restricted API token may add an address only inside a range already assigned to its own
profiles' devices and never one overlapping another profile's devices, so it cannot capture
another device's traffic. An identical address on two devices is refused.

Source addresses on a LAN can be spoofed by another host; tokens are the stronger identity. Use
tokens where it matters.

**Browsers and tokens.** Browsers send proxy credentials only after the proxy answers `407`
(Proxy-Authenticate) and, with the proxy closing after the `407`, retry on a new connection. A
connection whose first request has no credentials is therefore resolved by address, or to
`default`, and stays that way. To identify browsers by token reliably set
`proxy.require_device_token = true`: the `407` challenge is what makes the browser send the token.
Without it, clients that do not send credentials unprompted fall back to their address or the
default profile.

`proxy.require_device_token = true` makes explicit-proxy connections without a known token fail
with `407`. It does not affect transparent mode. Revoking a token takes effect on open
connections at their next request.

## Rule limits

A profile's own rules support network, cosmetic and exception rules. Rules that rewrite pages or
responses (`$replace`, `$urltransform`, `#%#` scripts, snippets) are not applied from a profile's
rules; keep those in the global lists or rules.

## Per-site "ad blocking off" from the panel

The in-page panel writes the exception to the rules of the requesting device's profile only. For
the `default` profile it uses the global custom rules as before.

## Per-site switches ("My rules")

Each profile (the default one too) has its own per-site switches, after uBlock Origin's "My rules":
`no-popups`, `no-scripting`, `no-remote-fonts`, `no-cosmetic-filtering`, `no-csp-reports` and
`no-large-media` (stored and exported; large media is not held back yet), each `on` or `off` for a
site or for every site (`*`). For a page, the most specific entry wins (the host, then each parent
domain, then `*`) and an explicit `off` beats an inherited `on`; a switch nothing sets is off.
An IPv4 address broadens one number at a time (`1.2.3.4`, `1.2.3`, `1.2`, `1`, `*`), as in uBO.

* `no-popups`: every pop-up the site opens is closed, with or without a `$popup` rule and before
  any exception is looked at; links you click still open, pop-unders are left to `$popunder`
  rules. It needs the browser extension and the `close_popups` setting, which stays the master
  switch for all closing: with "Close pop-ups" off in Settings the switch does nothing, and
  `GET /my-rules/switches/site/{host}` says so in an `inert` field next to `no-popups`.
* `no-scripting`: the page runs no script. Script and worker requests are blocked (whatever the
  filters say), and the document (every sub-frame document too) gets a separate
  `Content-Security-Policy: script-src 'nonce-<n>'`, where `<n>` is the nonce of the script tags
  Argus put in that document, or `script-src 'none'` when it put none. So inline code, event
  handlers, `eval`, scripts of third-party frames, scripts fetched without a `Referer` and scripts
  from the browser cache all stop, which the request block alone cannot do (uBO's
  `script-src http: https:` leaves those open). Argus's own scripts (procedural cosmetic
  filters, scriptlets, the in-page panel, userscripts) keep working, as uBO's content scripts do
  under its switch; they and anything they load carry the nonce, and `'strict-dynamic'` is never
  used, so a script the page inserts cannot ride along. The site's own policy stays; `<noscript>`
  content shows.
* `no-remote-fonts`: font requests are blocked, first and third party, and the document gets
  `font-src 'none'`: no remote font, even from the browser cache, and no `data:` font (uBO gets
  the same from `font-src *` plus its request block).
* `no-cosmetic-filtering`: nothing is hidden on the page (as `$elemhide`); scriptlets and HTML
  filters stay on.
* `no-csp-reports`: CSP violation reports (a `POST` with `application/csp-report` or
  `application/reports+json`) are blocked. As in uBO the switch is looked up by the report's own
  host, not the page's.

A switch is judged by the page of the tab, which the proxy cannot see, so each kind of request
answers to what it can know:

* A top-level document answers to its own host only. Nothing recorded from other pages affects it
  and it records nothing.
* A frame document answers to its own host, to its parent's own switches (the `Referer` page) and
  to everything recorded for its parent's origin: the document switches that were in force for any
  frame document of that origin on that device in the last 30 minutes. Switches only add up, so a
  frame, a navigation or a flood from another page cannot lift one. A frame the browser sent no
  `Referer` for (its parent has `Referrer-Policy: no-referrer` or `same-origin`, by header,
  `<meta name=referrer>` or `<iframe referrerpolicy>`) inherits what such pages on the device have
  recorded. The record is origin-keyed and bounded in memory (32 MiB, all devices together); when
  an entry is evicted only inheritance two or more levels up is lost, never a direct parent's own
  switch. The same origin framed in a switched tab and open in another tab is switched in both for
  its own frames, for up to 30 minutes.
* A script or font request is blocked on the host of its literal `Referer` only, which is a strict
  subset of what the page's own policy blocks; the policy decides the rest (a font fetched by a
  CDN stylesheet is stopped by `font-src 'none'`, not by the request block).
* A CSP report is judged by the report's own host.

A fully qualified name (`example.com.`) is the same site as `example.com`.

On a profile with at least one switch on, no HTML document is ever fresh: Argus rewrites its
`Cache-Control` to drop `max-age`, `s-maxage`, `immutable` and the stale directives and adds
`no-cache` (an origin `no-store` stays), so every navigation reaches Argus and unswitched sites
keep their `304`s. A document a switch shapes, and any HTML of a switched host whatever asked for
it (a `fetch`, a prefetch, an `<object>`), is `no-store` with no validators, and is requested from
the origin with no `If-None-Match`, `If-Modified-Since`, `If-Unmodified-Since`, `If-Range` or
`Range`: a copy made under a switch is never stored, so none can be revalidated, merged or
prefetched into a page without the policy. A `304` on such a profile loses `Cache-Control`,
`Expires`, `Pragma`, `Content-Type`, `Content-Disposition`, `X-Content-Type-Options`,
`Content-Security-Policy`, its report-only form and `Permissions-Policy` (browsers merge a `304`'s
headers into the stored entry), and a `304` to a request that carried no validator is a 502. When
a switch turns on for an origin, the first document or frame response from it adds
`Clear-Site-Data: "cache"` (never `storage` or `cookies`), once per change. A service worker
script of a site a document switch applies to is replaced by a worker that unregisters itself,
whatever the service-worker guard setting and its exempt list say, and every document a switch
shapes unregisters the site's workers; CacheStorage and IndexedDB are never touched. A worker
script on such a profile is never fresh. `no-scripting` also sets `object-src 'none'` (an
`<object>` or `<embed>` document does not inherit the page's policy).

A site Argus is switched off for (the per-site "ad blocking off", or an `@@...$document`
exception) is left alone by every switch. A flip is saved and live on the next request: the
switches live in their own table, so no engine or profile is rebuilt, and a profile without
switches costs one atomic read per request. Deleting a profile deletes its switches.

The API is `GET /my-rules/switches/site/{host}` and `PUT`/`DELETE
/my-rules/switches/site/{host}/{switch}` (`PUT` body `{"on": true|false}`; `DELETE` puts the
switch back to inheriting; hosts are lowercase, IDNs as punycode, no port or path). The
extension's `rules:site` is enough for a real site: a registrable domain or any subdomain of one,
a full host name of at least two labels under a top-level name the public suffix list does not
know (`router.lan`, `foo.internal`), `localhost`, or a full IPv4 address. `*`, a public suffix
(`com`, `co.uk`, `github.io`), a bare label such as `lan`, `internal` or `intranet`, and an IPv4
prefix need `rules:write`. The audit entry names the site, the switch and its new state
(`example.com no-scripting=on`, `=off`, `=inherit`). Also `GET`/`PUT /my-rules/text` (uBO
"My rules" text, import as merge or replace; dynamic filtering lines, URL rules and unsupported
switches are reported as skipped; `behind-the-scene` lines are kept and never apply; at most
256 KiB and 4096 sites) and `GET`/`PUT /my-rules/settings` (`large_media_kib`, default 50). Each
takes `?profile=`.

## Editing and rebuilding

Changes to profiles, devices or lists are compiled in the background and debounced. Profile edits
apply to open connections on their next request; device reassignment is picked up on the next
request too. If a rebuild fails (invalid rules, missing list), the profile keeps its previous
compiled state, or uses the default profile's engine if it was never built, and the error is
recorded in the build status.

## Deleting and renaming a profile

A profile that devices still use cannot be deleted. Deleting one removes everything under its
namespace (a sweep after every build pass and at startup also removes the namespaces of profiles
that no longer exist, for example one created and deleted within a debounce window, or deleted
while the proxy was down; failed removals are retried every 30 seconds): userscripts, GM values and cookies, script-policy rules, temporary grants, panel
settings, PIN and lockout state, and its script control. Profile ids are never reused (the store
keeps a high-water mark), so a profile created later, even with the same name, gets a new
namespace and starts empty.

Renaming a profile changes its label only. Its userscripts, GM values, policy and PIN state stay
where they are.

## Build status and device activity

The profile API reports the proxy's last build of each profile (`last_built`, and `last_error`
when the last attempt failed and the previous state is still serving). A device's `last_seen` is
the last time a connection resolved to it (second resolution). It is recorded in proxy memory at
connection resolve time, not per request, and is empty until the device connects after a proxy
start.
