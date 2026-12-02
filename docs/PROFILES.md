# Per-device profiles

A profile is a named filtering configuration. Devices are mapped to profiles; a device with no
mapping uses the built-in `default` profile.

## What a profile contains

- **Lists**: the filter lists enabled for it (any list in the catalogue, whether or not it is
  enabled globally). Profiles with the same set of lists share one compiled engine.
- **Rules**: custom rules text, compiled as a small overlay checked after the lists. An overlay
  exception beats a list block; an overlay block beats a list allow. Cosmetics are merged from
  both engines: an overlay `site#@#.selector` cancels the list's hide of that selector on that
  site, and an overlay `@@||site^$generichide` stops generic hiding there (the lists' too),
  including the dynamic hiding the page asks for. Limits of the underlying engine: a bare (site-less)
  `#@#.selector` in the overlay only affects the overlay's own rules; an overlay exception does
  not cancel a list's procedural filter (`:has-text`, `:remove()`, ...); and `$elemhide` is
  not supported (in lists or overlay). A `$genericblock` exception in the overlay
  does work (it and the lists' exceptions each switch off the generic blocking rules of both
  engines for that page), and so do `$csp`, `$inline-script` / `$inline-font` and
  `$referrerpolicy` rules and their exceptions: they are judged together with the lists' (an
  own exception cancels a list's policy, a list's never cancels an own one, `@@$document` /
  `@@$urlblock` work across them, the profile's own `$referrerpolicy` wins). `@@$urlblock` and
  `@@$document` also lift the blocking of the requests the covered page makes (and its `$cookie`,
  `$removeheader`, `$permissions` rules), `@@$content` / `@@$document` its `$replace`, `$jsonprune`,
  `$hls` and HTML filters, as AdGuard's KB says: an own exception lifts the lists' rules and the
  own ones, a list's exception the lists' only, so a list never switches off an own rule
  (`$important` rules do not outrank the exception; `$network` rules and the per-site switches
  stay; a request that names no page lifts nothing; an origin-only `Referer` is covered only by a
  host-wide exception unless the proxy saw the page). Every extended rule is applied from
  the overlay too, as it is from a list (see "Rule limits").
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

## Device tags and DNS rules

A device has a name, its addresses and, optionally, tags. A DNS list (AdGuard Home syntax, or any
list that uses its modifiers) can scope a rule to devices:

- `$client=` takes quoted device names (`'Frank\'s laptop'`, a quote inside a name is escaped with
  `\`), addresses and prefixes (`192.168.0.0/24`), separated by `|`; a `~` in front excludes. A
  device matches by its name and by its single addresses (and by the address the connection comes
  from); a connection that belongs to no device only has its address.
- `$ctag=` takes tags, separated by `|`, with `~` to exclude. Tags are fixed (as in AdGuard Home):
  `device_audio`, `device_camera`, `device_gameconsole`, `device_laptop`, `device_nas`, `device_pc`,
  `device_phone`, `device_printer`, `device_securityalarm`, `device_tablet`, `device_tv`,
  `device_other`, `os_android`, `os_ios`, `os_linux`, `os_macos`, `os_windows`, `os_other`,
  `user_admin`, `user_regular`, `user_child`. A device with no tags matches no positive `$ctag` and
  every `~` one. Set a device's tags on the Devices page or with `tags` in `POST /devices` and
  `PUT /devices/{id}`; an unknown or repeated tag is refused with 400.

What the rules do (AdGuard Home semantics, enforced where Argus connects to the host):

- `$dnsrewrite=` makes the request connect to the rewritten address; several rewrites of a host
  combine (all their A and AAAA addresses, a CNAME replaces them). A rewrite to a name resolves
  that name once (its own rules are not asked again). `NXDOMAIN`, `REFUSED`, `SERVFAIL` and the
  other response codes fail the request like a failed lookup. `@@...$dnsrewrite` cancels all
  rewrites of the host, `@@...$dnsrewrite=1.2.3.4` the ones with that value; a plain `@@` rule does
  not cancel a rewrite. A rewrite outranks blocking. The rewritten addresses go through the
  destination policy like any resolved address.
- `$dnstype=A` or `AAAA` removes that family from the addresses the request may use (both: the host
  is blocked). Other record types (`MX`, `TXT`, `HTTPS`, ...) are not applicable: Argus is not asked
  for them, and the Rules view says so.
- `$client`, `$ctag`, `$important`, `$badfilter` and `$denyallow` (a host the rule does not apply to,
  judged against the request's host) scope or order the rules as in AdGuard Home. A profile's own
  rules are asked first; when they say anything about a host their answer is used instead of the
  lists'.

Rules of a list that do not use these modifiers are unchanged.

## List variants

A list can write rules for some browsers only (`!#if env_firefox`, `env_edge`, `env_safari`,
`env_mobile`, `env_chromium`, and AdGuard's `adguard_ext_*` tokens; expressions with `&&`, `||` and
`!` work). Argus reads the browser (Chrome, Edge, Firefox, Safari; desktop or mobile) from the
connection's first request that names one (`Sec-CH-UA`, `User-Agent`, `Sec-CH-UA-Mobile`) and judges
that connection's requests with the rules of that browser; a client it cannot tell is Chrome on
desktop. Edge counts for `env_edge` and `env_chromium`. Rules for every browser are built as always;
the rest are built apart, one overlay per set of browsers, and a request is judged by the base rules
and by every overlay that holds its browser: either may block (an `$important` block wins), an
exception of either cancels a plain block of the other, and a `$badfilter` written for some
browsers only keeps the rule for the others. A list with no such branch has no overlay. Your own
rules take part the same way.

## Rule limits

A profile's own rules support network, cosmetic and exception rules, and every extended rule
kind, on requests and on responses alike: `$redirect` / `$redirect-rule`, `$removeparam`,
`$urltransform`, `$urlskip`, `$cookie` (on what the browser sends and on what the server sets),
`$removeheader` (request and response), `$method`, `$denyallow`, a `$to` with a pattern, `$header` /
`requestheader=`, `top=`, `$network`, `$ipaddress`, `$cname`, `$popup` / `$popunder`, `$stealth`,
`$replace`, `$jsonprune`, `$xmlprune`, `$hls`, `$permissions`, `$csp`, `$inline-*`,
`$referrerpolicy`, HTML filters (`##^`, `$$`), `[$url=]`, `#%#` and snippet rules, scriptlets,
procedural cosmetics, the page-level exceptions (`$content`, `$elemhide`, `$specifichide`,
`$generichide`, `$jsinject`, `$extension`, `$urlblock`, `$genericblock`), and `$badfilter`. They
are judged together with the profile's lists as two layers, and the own layer overrides the
lists, as the overlay engine does above: an own exception (`@@`) cancels a list rule that matches,
even an `$important` one; a list's exception never cancels an own rule; inside one layer the usual
rules hold (`$important` beats a plain exception); an own `$badfilter` switches off the list rule
with the same text, whatever its kind (a list's `$badfilter` never touches an own rule). Where both
layers act on one request or response:

- a block (a request block, a `$header` response block) holds if any rule survives; the log shows
  the own rule first;
- the `$redirect` with the highest `:priority` wins and an own one wins a tie; `$removeparam`
  removals are united; `$urltransform` rules run in turn, the lists' first; an own `$network`
  verdict (block or bypass) wins over the lists';
- `$removeheader`, `$cookie` and `$permissions` are united (for one cookie, the own `maxAge` /
  `sameSite` is written last and wins; `$permissions` values merge into one header); `$csp` is one
  header per policy; for `$referrerpolicy` an own rule wins, else the lists';
- body rewrites (`$replace`, `$jsonprune`, `$xmlprune`, `$hls`) run in turn over one body, the
  lists' first; HTML filters are united (one written identically in both is applied once);
  injections (scriptlets, `#%#`, `#$#`, procedural cosmetics) are the lists' then the own, each
  once; `$extension` exceptions of either layer switch userscripts off.

This differs from uBO and AdGuard, where user filters are one more list. The same holds for the
cosmetic engines and the page-level exceptions: a list's `@@$elemhide`, `$specifichide`,
`$generichide`, `$jsinject` or `@@$document` switches off the lists' hides and scriptlets, never the
profile's; the profile's own switches off both. An own `site#@#+js(name, args)` also cancels the
lists' scriptlet of that call (`#@#+js()` all of them).

## `$extension` exceptions: any list can switch userscripts off

`@@...$extension` (AdGuard) is an exception that disables userscripts on the pages it matches:
bare, all of them; `$extension="Name"|'Other'` only those `@name`s; `$extension=~"Name"` all but
those. As in AdGuard it comes from any list: a subscription you added can therefore switch your own
Argus userscripts off on the sites it names, and nothing marks the list as trusted for this. Check
what a list carries before you subscribe (the rule viewer shows these exceptions), or remove the
list. It affects userscripts only (not scripts, scriptlets or cosmetic rules), a `$document`
exception does not do it, names match exactly, and a blocking `$extension` rule is invalid.

## Per-site "ad blocking off" from the panel

The in-page panel writes the exception to the rules of the requesting device's profile only. For
the `default` profile it uses the global custom rules as before.

## Per-site switches ("My rules")

Each profile (the default one too) has its own per-site switches, after uBlock Origin's "My rules":
`no-popups`, `no-scripting`, `no-remote-fonts`, `no-cosmetic-filtering`, `no-csp-reports` and
`no-large-media`, each `on` or `off` for a
site or for every site (`*`). For a page, the most specific entry wins (the host, then each parent
domain, then `*`) and an explicit `off` beats an inherited `on`; a switch nothing sets is off.
An IPv4 address broadens one number at a time (`1.2.3.4`, `1.2.3`, `1.2`, `1`, `*`), as in uBO.

* `no-popups`: every pop-up the site opens is closed, with or without a `$popup` rule and before
  any exception is looked at (a static `@@||x^$document` exception does not lift it, as in uBO's
  `popupMatch`, which checks the switch first; Argus being off for the site does); links you click still open, pop-unders are left to `$popunder`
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
* `no-large-media`: an image (`img`, favicon, CSS background) or media (`video`, `audio`, `track`)
  request whose response is large is not delivered. The page is the request's page (its `Referer`,
  or the page a stylesheet belongs to for the images a stylesheet loads), so a CDN's own host never
  needs the switch. "Large" is the profile's `large_media_kib` (default 50): the response's
  `Content-Length`, in whole KiB rounded down, at or above it (as in uBO). A `206` is judged by the
  whole file's size from `Content-Range` (uBO judges the part, which lets a ranged player through);
  without a usable `Content-Range` total the part's own length counts. A body with no length
  (chunked, or HTTP/2 without `content-length`) is forwarded and cut off (HTTP/1: the connection
  is closed; HTTP/2: the stream is reset) once the bytes forwarded reach the threshold, where uBO
  lets it through; a threshold of 0 holds back everything, at the headers. The answer is a `403`
  with no body, `Cache-Control: no-store` and `x-adblock: large-media`, so the element fires
  `error` and is never cached as failed, and the request is logged as blocked with the rule
  `no-large-media: <site> true` (the cut-off kind is logged when it is cut, once). `HEAD`,
  `304`, redirects and error responses are not judged; fetches (`XHR`), fonts, scripts and
  documents are not covered (a media document opened on its own is a document). Where the
  switch is on, the encoded length counts (a `Content-Encoding` is not undone first). Argus being off for the
  site outranks the switch. Without the switch for the page nothing changes: no table walk, and
  the response is byte-identical.

  The browser extension adds click-to-load: when something was held back it puts "Click to load"
  on the failed image or video, and the popup's Switches card shows the count with "Load all on
  this page". One click lets large images and media of the page through for 5 seconds (uBO's window)
  and remembers the media URLs loaded in it, so seeking in a video you started keeps working.
  "Load all" lasts until the tab leaves the page's site or 30 minutes pass without a large
  response being let through. The allowance belongs to the extension's session (the browser, i.e.
  the device) and the page's host, never to other devices or other sites, and it only applies to traffic
  that arrives on the extension's own proxy route (so the proxy can tell the browser); it is kept in memory
  only, so a restart of Argus or the end of the session clears it. "Load all" stays alive as long as
  the page keeps loading large media (each let-through response extends the 30 minutes), so it lasts
  until the tab leaves the site or the page goes quiet. Click-to-load needs the extension route:
  without the extension, held-back media stays held back and there is no button.

  Without the extension the switch is judged per frame, by the `Referer` of each request (the
  frame's own URL), where uBO judges per tab; with the extension a click or "Load all" is scoped the
  same way, to the page host of the frame the request belongs to.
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
  `Referer` for inherits what the device's register holds, and the register is set by
  construction: every document (top-level or frame) Argus serves with `no-scripting` in force
  puts the device in it for 30 minutes (idle), whatever its headers, markup or redirects say.
  Nothing about the page is looked at, because a page has too many ways to make its frames lose
  the `Referer` (a `Referrer-Policy` header on the page or on a redirect, a meta tag, an
  attribute, a `data:` frame, entity-encoded markup, a meta refresh, a body Argus cannot read).
  The price is an over-block: while the device has loaded a page under `no-scripting` in the last
  30 minutes, every cross-site frame that sends no `Referer` (on any site, a page that withholds
  it or an `http:` frame of an `https:` page) is loaded with scripts blocked, and it keeps the
  register alive while such frames load. The record is origin-keyed and bounded in memory (32 MiB, all devices together); when
  an entry is evicted only inheritance two or more levels up is lost, never a direct parent's own
  switch. The same origin framed in a switched tab and open in another tab is switched in both for
  its own frames, for up to 30 minutes.
* A page that sends `Referrer-Policy: no-referrer` (its own policy, or a `$referrerpolicy=no-referrer`
  rule from a list, which replaces or tightens it, and the `<meta name="referrer">` the same) sends no
  `Referer` from its frames and subrequests, and Argus reads page attribution from that header, so
  for those requests:
  * the no-scripting register is unaffected (it is set by construction, above); more frames of such
    pages arrive with no `Referer`, so more of them are shaped by the register while it is held (the
    over-block above widens, it never narrows);
  * `$domain=`, `$genericblock` and third-party checks name the requesting page by, in order, the
    page hint (the navigation Argus served for that tab, recorded per device), the `Referer`, the
    `Origin` header (sent on CORS and POST requests even under `no-referrer`), then the request's
    own address when `Sec-Fetch-Site` is not `cross-site`; a cross-site request with none of them has
    no page at all. So under `no-referrer` without a hint, a `$domain=site` rule can miss, a
    cross-site request is judged with no source page (rules that depend on the page, such as
    `$domain=` and `$genericblock` exceptions, cannot apply), and a same-site one looks first-party. A
    `strict-origin`-style policy still gives the origin, enough for host-based checks but not for a
    path-scoped rule.
  A list can only add this for pages it names, and from an untrusted list only values no looser than
  the browser default.
* A script or font request is blocked on the host of its literal `Referer` only, which is a strict
  subset of what the page's own policy blocks; the policy decides the rest (a font fetched by a
  CDN stylesheet is stopped by `font-src 'none'`, not by the request block).
* A CSP report is judged by the report's own host.

A fully qualified name (`example.com.`) is the same site as `example.com`.

On a profile with at least one switch on, no HTML document is ever fresh: Argus rewrites its
`Cache-Control` to drop `max-age`, `s-maxage`, `immutable` and the stale directives and adds
`no-cache` (an origin `no-store` stays), validators stay, so every navigation reaches Argus and
sites with no switch keep their `304`s. That is all `no-remote-fonts` and `no-cosmetic-filtering`
get: the policy or the hiding they add reaches a page the browser already holds when it next
receives a full copy of it (a hard reload does it; uBO needs a reload as well). A redirect with
no usable `Location` (its body is shown) counts as a document.

`no-scripting` is the security boundary and gets the rest. A document it shapes, and any HTML of a
host it is on for, whatever asked for it (a `fetch`, a prefetch, an `<img>` SVG, an `<object>`), is
`no-store` with no validators; a document it shapes is requested from the origin with no
`If-None-Match`, `If-Modified-Since`, `If-Unmodified-Since`, `If-Range` or `Range`: a copy made
under it is never stored, so none can be revalidated, merged or prefetched into a page without the
policy. A `304` on a profile with switches loses `Cache-Control`, `Expires`, `Pragma`,
`Content-Type`, `Content-Disposition`, `X-Content-Type-Options`, `Content-Security-Policy`, its
report-only form and `Permissions-Policy` (browsers merge a `304`'s headers into the stored entry);
a `304` to a request whose validators Argus removed is a 502, and every other `304` is the
origin's. The first document or frame response of an origin served under `no-scripting` (the
origin's own switch, or one a frame inherits) adds `Clear-Site-Data: "cache"` (never `storage` or
`cookies`), once per origin and kind of document (top-level or frame, as a browser may keep
separate caches). The record is a fixed-size table of 64-bit keyed fingerprints (SipHash with a random
key saved beside it; 65,536 slots, 512 KiB, `cleared.bits` in the data directory), so it survives a
restart, and it answers "already cleared" only on an exact 64-bit match (a never-seen origin is
taken for cleared with probability about entries / 2^64). A page that does not know the key cannot
aim at a slot. Only when more origins than slots are recorded is an old entry overwritten, and that
origin is then cleared once more (cheap). It starts afresh also when the profile has had no
switch on at all (pages were then served as without the feature and may have been stored fresh),
and an origin is forgotten, so that its next shaped document response clears again, whenever
Argus serves or tunnels a document-like response of a host `no-scripting` is on for while shaping
is suppressed (the engine or the listener is off, Argus is off for the site, the host is bypassed
or tunnelled): the browser may have stored it with the origin's own max-age. A service worker
script of a site `no-scripting` applies to (the script's own host, or the host of its `Referer`,
which is the registering page; nothing recorded from other pages, so a top-level site's worker is
never touched because another page framed it) is replaced by a worker that unregisters itself,
whatever the service-worker guard setting and its exempt list say, and every document `no-scripting`
shapes (including a frame that inherited it) unregisters the site's workers; CacheStorage and
IndexedDB are never touched. A worker script is never fresh while `no-scripting` is on for some
site. A document of a host `no-scripting` is on for that arrives as a fetch (Firefox forwards a
worker's `fetch(event.request)` navigation as `Sec-Fetch-Dest: empty`) carries the host's own
policy. `no-scripting` also sets `object-src 'none'` (an `<object>` or `<embed>` document does not
inherit the page's policy).

Limits. A worker that answers navigations from its own cache keeps doing so until the browser's
own check of the worker script (a navigation does not trigger one; up to 24 hours) or the
extension's reload (the popup reloads the page with the cache and the worker bypassed, see
"In the browser extension" below): Argus sees none of those navigations. A page restored by Back/Forward or from
the instant-back cache, and a speculatively prefetched or prerendered page activated after a flip
(Chromium holds the response), show the old state until reloaded. With `no-scripting` for `*`
every HTML-like response of every host is `no-store` and every origin is cleared once and loses its
worker; that is what the switch means. A copy a browser stored before the profile had any switch,
and that is still fresh, is served with no request until an Argus response for that origin
arrives (and, in Firefox, only the partition that response belongs to is cleared). The same origin
framed in a switched tab and open elsewhere is switched for its own frames for up to 30 minutes.
Inheritance two or more levels up is lost when the 32 MiB frame record evicts it, after 30 idle
minutes, or when a parent was answered by a service worker; a dynamically created `Referer`-less
frame on a page whose switches exclude `no-scripting` is not tied to it. `<object>` and `<embed>`
content does not load on a `no-scripting` page. The register's over-block is stated above. A
copy of a document stored while shaping was suppressed is cleared by the first shaped document
response of its origin afterwards; until a document of that origin reaches Argus again (a copy
served from the cache needs no request), it is served as stored.

While `no-scripting` is on for some site, a frame or document that Argus decrypts but does not
shape (the engine or the listener's ad blocking is off, Argus is off for that site) gets the same
`Cache-Control` rewrite as above and nothing else (validators, `Expires` and every other header stay,
a `304` included): a browser that stores it meanwhile asks again once Argus is back, and the answer
is then shaped. So a third-party frame of a switched page cannot run from a copy stored during a
pause. A host forwarded as-is (full bypass) is not touched, and neither is a profile with no
`no-scripting` on anywhere (served as without the feature). A response Argus cannot change is not
covered: a connection that is tunnelled (not decrypted: "Don't decrypt this site", Extended
Validation sites, the fail-safe before the lists load) leaves the origin's own `Cache-Control` as
sent. A copy stored through such a tunnel, or from a host forwarded as-is, is served from the
cache without asking Argus until it expires; Argus then forgets that the origin was cleared (for
a tunnelled host with `no-scripting` of its own) so its next shaped document clears the cache
again, but a frame of another host that inherits the switch is not covered.

A site Argus is switched off for (the per-site "ad blocking off") is left alone by every switch,
as uBlock Origin's power button is. A static `@@||x^$document` exception from a list is not
Argus being off: as in uBO (`traffic.js` `injectCSP` and `pagestore.js` `filterScripting` look at
the trusted-sites list and the switches, never at a `$document` filter), a switch still applies
there. Nor is any other exception a list may carry (`@@*$domain=x`): only the per-site line
(`@@$domain=x`, written next to the sentinel rule `||adblock.invalid^`) in your own rules (My rules or
a profile's overlay) counts, decided by where the line comes from: no subscribed list can turn a site
off, whatever it contains, and a list exception that wins over your line does not hide it. A flip is saved and live on the next request: the
switches live in their own table, so no engine or profile is rebuilt, and a profile without
switches costs one atomic read per request. Deleting a profile deletes its switches.

### In the browser extension

The extension's popup has a "Switches for <host>" card under the actions: Block pop-ups
(`no-popups`), Disable JavaScript (`no-scripting`), Block remote fonts (`no-remote-fonts`) and
Disable cosmetic filtering (`no-cosmetic-filtering`), for the tab's exact host (the server
resolves parent domains and `*`). Each shows the state in force and, when a parent domain or all
sites decide it, where it comes from ("from example.com", "from all sites"). Turning one off where
the host has its own entry removes that entry when the inherited state is already off, and writes
an explicit `off` otherwise, so the table stays as small as uBO's. The extension only ever writes
the host itself: parent domains, `*` and address prefixes are for the dashboard. The switches are
the ones of the profile this browser's traffic is filtered with, which the extension asks Argus for
(`GET /ext/profile`: the profile its token pins once the browser's proxy connections are bound
to the session, else the one every page of its session resolved to since the devices last
changed, else the only profile there is; a token's profile restriction alone proves nothing, as
the traffic is resolved by address). When that cannot be told (no page has loaded yet, or devices
sharing the address differ) the card says so and changes nothing; "Argus on this site" follows the same profile. The card is greyed for a site Argus does
not decrypt or is off for. Private windows share the profile's switches.

The page reloads when the popup closes (or at "Reload now"), with the browser's cache and any
service worker bypassed, so the first load already sees the new switches, as in uBO. No
`browsingData` permission is needed.

The API is `GET /my-rules/switches/site/{host}` and `PUT`/`DELETE
/my-rules/switches/site/{host}/{switch}` (`PUT` body `{"on": true|false}`; `DELETE` puts the
switch back to inheriting; hosts are lowercase, IDNs as punycode, no port or path). The
extension's `rules:site` is enough for a real site: a registrable domain or any subdomain of one,
a full host name of at least two labels under a top-level name the public suffix list does not
know (`router.lan`, `foo.internal`), `localhost`, or a full IPv4 address. `*`, a public suffix
(`com`, `co.uk`, `github.io`), a bare label such as `lan`, `internal` or `intranet`, and an IPv4
prefix need `rules:write`. The audit entry names the site, the switch and its new state
(`example.com no-scripting=on`, `=off`, `=inherit`). `GET /my-rules/switches` (`rules:read`) lists
every entry of the profile (`host`, `switch`, `on`; `*` first, then by host, then in the switches'
order; the reserved `behind-the-scene` scope is left out) with `large_media_kib` and the site
limit `max_sites`. Also `GET`/`PUT /my-rules/text` (uBO
"My rules" text, the switches and the permanent dynamic filtering and URL rules in one text,
import as merge or replace; unsupported switches and lines that are no rule are reported as
skipped; `behind-the-scene` switch lines are kept and never apply; at most
256 KiB and 4096 sites) and `GET`/`PUT /my-rules/settings` (`large_media_kib`, default 50). Each
takes `?profile=`.

In the web UI, Filters > Site switches edits the switches of the profile chosen in the navbar: a
table of the entries (site, switch, on or off) with a filter box, an Add / Edit drawer (a site, `*`
for every site, a parent domain or an IPv4 prefix; the dashboard has `rules:write`), Remove in
place, and "Check a site", which shows what is in force for one site and which entry decides each
switch (and when `no-popups` does nothing because Settings has Close pop-ups off). Changing the
site or the switch of an entry saves the new entry first and then removes the old one, so a failed
save never loses a rule. The same tab sets the large-media threshold. An empty table reads "No
switches yet. Sites follow your filters."

## Dynamic filtering and URL rules ("My rules")

Each profile also has uBlock Origin's dynamic filtering (the matrix) and URL rules, a faithful port
of uBO's `dynamic-net-filtering.js` and `url-net-filtering.js`. A rule is `source destination type
action` (hosts) or `source URL type action` (URL rules):

```
example.com * 3p-script block          # on example.com, block third-party scripts
* * 3p block                           # everywhere, block third-party requests
example.com cdn.test * allow           # on example.com, allow cdn.test (and its subdomains)
* * inline-script block                # forbid inline script everywhere
behind-the-scene * * noop              # requests that belong to no page
example.com https://x.test/lib/ script allow   # a URL rule: the longest matching prefix wins
```

Types are `*`, `image`, `3p`, `inline-script`, `1p-script`, `3p-script` and `3p-frame`; a rule for a
specific destination takes the type `*`. Actions are `block`, `allow` and `noop`. Sources and
destinations are hosts (IDNs as punycode, lowercase), `*`, or a parent domain, which covers its
subdomains; an IPv4 source broadens one number at a time.

How a request is judged, as in uBO: the URL rules first (the source host, then each parent domain,
then `*`; under one source the exact type, then `*`; the longest matching URL prefix), and a hit of
any action, `noop` included, ends it. Without a URL hit the matrix decides: a rule for the
destination host or one of its parent domains (any type), then, for a third-party request, the
`3p-script` (scripts) or `3p-frame` (frames and objects) cell and the `3p` cell, for a first-party
script the `1p-script` cell, then the cell of the request's own type (`image`), then `* * *`; for
each cell the source chain is walked from the page's host to `*`. The first non-empty cell wins,
`noop` too, so a narrower `noop` hides a broader `block`. Party is by registrable domain. What the
action does:

- `block` blocks the request whatever the lists say; an exception does not help. A `$redirect`
  resource a list would serve for the request still answers it (uBO's redirect-rule). The log names
  the rule (`example.com * 3p-script block`).
- `allow` lifts a block of the lists, `$important` rules included.
- `noop` leaves the decision to the lists.
- `inline-script` `block` adds a `script-src` policy to the page's documents and frames that
  forbids inline code, event handlers and `javascript:` URLs while external scripts run
  (`script-src 'unsafe-eval' * blob: data:`, plus the nonce of Argus's own scripts).

The matrix judges what a page loads, not the page itself: top-level documents are never judged. A
request that names no page (no `Referer` or `Origin` and a cross-site fetch) is judged under
`behind-the-scene`. It applies to WebSocket handshakes and to the canonical name a CNAME uncloaking
finds. A profile with no rules pays one atomic load per request.

Each profile has two layers. The permanent rules are stored (and are what My rules exports); the
session rules are what requests are judged by. An edit in the extension's popup changes the session
and is live at once; its padlock (`POST /ext/matrix/commit`) makes the session permanent and Revert
drops it. The dashboard's Filters > Site switches > "Dynamic rules" shows both columns, their
difference, Commit and Revert, and imports and exports the whole My rules text. Replacing the
permanent layer (or importing My rules text) resets the session to it; an import that merges keeps
uncommitted session edits.

The extension's popup shows the matrix of the page: a global and a local (this site) column, rows
for the request types and for the hosts the page has seen, grouped by registrable domain. A click on
a cell cycles block, allow, noop and no rule; an inherited rule is drawn dashed.

API (each takes `?profile=`): `GET /my-rules/dynamic` (`rules:read`: `permanent`, `session`,
`dirty`), `PUT /my-rules/dynamic` (`rules:write`; body `{"layer": "session"|"permanent", "text":
...}`, at most 256 KiB and 50000 rules, lines that are no rule are reported as skipped),
`POST /my-rules/dynamic/commit` and `/revert` (`rules:write`); for the extension (`rules:ext`, or
`rules:read` / `rules:write`) `GET /ext/matrix?site=&hosts=a,b` (the rows with each cell's own rule
and the rule in force), `PUT /ext/matrix` (one cell; the column is `*` or the site; no `action`
clears it), `POST /ext/matrix/commit` and `/revert`. The old per-site grid of the popup wrote custom
rules `||host^$domain=site` and `@@||host^$domain=site`; once, at the first start of this version,
those exact lines move out of the custom rules into the default profile's permanent rules as `site
host * block|allow`.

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

## `$genericblock`: pages, reach and cost

`@@...$genericblock` (AdGuard) switches off the generic blocking rules (no permitted `$domain=`;
a `~domain`-only rule counts as generic) on the page it covers. uBlock Origin does not support it:
`FilterCompiler.tokenIdToNormalizedType` maps it to the `unsupported` type, and `FilterCompiler.compile`
returns `FILTER_UNSUPPORTED` for a rule whose only type is `unsupported`, so the rule is discarded
(`src/js/static-net-filtering.js`, uBlock master). Argus enforces it for every list, as the
exception is only ever written for AdGuard.

`$elemhide` and HTML filtering (`##^`): in uBlock Origin `$elemhide` (`ehide`) is exactly
`specifichide` plus `generichide` (`FilterCompiler.process`, case `NODE_TYPE_NET_OPTION_NAME_EHIDE`), which
only gate the CSS retrieval in `CosmeticFilteringEngine.retrieveSpecificSelectors`
(`noSpecificCosmeticFiltering` / `noGenericCosmeticFiltering`, `src/js/cosmetic-filtering.js`).
HTML filtering is a separate path, `htmlFilteringEngine.retrieve` called from the response
handler in `src/js/traffic.js`, and checks none of them. AdGuard's `$elemhide` does not touch
HTML filtering either (only `$content` does), so both dialects agree and Argus needs no
per-dialect rule: `$elemhide` never switches `##^` off.

- **Reach.** A plain exception leaves generic `$important` blocks in force; an `$important`
  exception (`@@...$genericblock,important`) switches them off too. `$redirect`, `$csp`,
  `$removeparam`, `$header`, `$popup` rules and every `@@` exception keep applying.
- **Which page.** A navigation is judged by its own URL. A request made by a page is judged by
  that page (hint, `Referer`, `Origin`). For a request made inside a cross-origin frame, Argus
  prefers the top page that framed it, when it saw the frame's navigation: a profile with a
  `$genericblock` exception remembers, per device, which top page each frame origin was last
  loaded under (bounded, expires when idle; a top-level navigation to the origin forgets it).
  With no such record the frame's own address decides. Two tabs of one device showing the same
  third-party origin under different pages can mislead each other (last navigation wins).
- **Build cost of the second engine.** The network engine of a list set is built twice: the full
  one, and one without the generic blocking rules (what a covered page is judged by). The second
  is built on every compile, even for a set with no `$genericblock` exception, because an
  exception can come later from a profile's own rules or another list set and the base cannot
  know. Measured on the 29 cached public lists (815k network rules): about 40 ms extra CPU per
  build (clone of the kept rules, then serialize), a 1.7 MiB blob next to the 53 MiB main one
  (about 4%), kept in the persisted engine file, and a transient copy of the kept rules in memory
  while the build runs. The blob is deserialized into an engine (about the size of the main one,
  41 MiB for these lists) only when an index has a `$genericblock` exception: right after the
  install, on the blocking pool; a profile whose own rules carry the exception warms its base the
  same way. If a request needs it before then, the request waits on the blocking pool, never on a
  worker. A set with no exception never builds it.
