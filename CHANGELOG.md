# Changelog

## Unreleased

- `no-scripting` no longer skips the one-time cache clean-up for some sites. The record of sites whose cache Argus already cleared (`Clear-Site-Data: "cache"`) was a bit table where two sites could share a bit, so a new site was sometimes taken for cleaned already, and the copy of its page that the browser had stored before the switch was turned on kept running its scripts until it expired. The chance grew with every site visited (about 1 in 1000 after a few thousand sites, up to 1 in 8 just before the table was reset). The record now keeps a 64-bit fingerprint per site; a site is taken for cleaned only on an exact match, and when it overflows (more than 65,000 sites) some entries are cleaned once more instead. The existing record file is discarded on upgrade, so each site is cleaned once more.

## 0.16.0 — 2026-11-30

- Signed-in clients on one address no longer starve each other. A request with valid credentials (web UI session, API token, the extension's token) now counts only against its own user or token (1000 a minute by default), not against the address's 100 a minute, which the extension's log poll and a few web UI tabs together used to exceed (the popup's switches stayed disabled and the log stalled on 429s). Requests without valid credentials still count against the address, including a wrong or expired token or cookie, so guessing tokens stays limited as before; login, register, refresh and extension-token keep their stricter per-address limit whatever else the request carries. The web UI's own files (page loads fetch dozens) no longer count against the address limit. Every 429 now carries `Retry-After`, and the web UI and the extension stop sending requests until it has passed instead of polling on; every 429 also names the bucket that refused in `X-RateLimit-Scope` (`global`, `ip`, `auth`, `principal`), and only the token's or user's own limit (or the global one) pauses a signed-in client, never `/auth/*`. A bad CSRF token on a valid session now counts against that user's limit, and while an address's limit is exhausted, credentials not shaped like ours are refused without being checked.
- `@@...$genericblock` exceptions (AdGuard syntax; the default AdGuard Base and Tracking Protection lists carry two) now work. On a page one covers, rules that have no permitted `$domain=` do not block: plain `||host/path` rules, a `$domain=~other` rule and the generic extended `$denyallow`, `$to` and `$method` blocks, while site-specific rules, `$important` rules, `$redirect`, `$csp`, `$removeparam` and every `@@` exception keep working, as in AdGuard. The exception can come from a list, your custom rules or a profile's own rules, and covers the generic rules of both. The Rules view shows these rules as enforced instead of not enforced. As in AdGuard, an `$important` exception also switches off generic `$important` blocks, and a request inside a cross-origin frame is judged by the top page that framed it when the proxy saw the frame load. Also, as in AdGuard and uBlock Origin, `@@...$elemhide` no longer switches off HTML filtering (`##^`); only `$content` does.
- Per-site switch `no-large-media` now holds large images and media back. An image, video or audio request of a page whose site has it on is answered at once, with no body and no caching, when its size reaches the profile's threshold (50 KiB by default, set in Filters > Site switches or `PUT /my-rules/settings`; 0 holds back everything), so the element shows as failed instead of downloading; it is logged as blocked with `no-large-media: <site> true`. The size is the response's `Content-Length`, whole KiB rounded down, as in uBlock Origin; a partial response (`206`, a player fetching a video in ranges) is judged by the whole file's size from `Content-Range`, which is stricter than uBO. A response with no length (chunked, or HTTP/2 without `content-length`) is forwarded and cut off once the bytes sent reach the threshold (uBO lets it through), and a threshold of 0 refuses it at the headers. `HEAD`, `304`, redirects, errors, scripts, fetches and fonts are left alone. A profile without the switch gets byte-identical responses and pays nothing. In the extension's popup the Switches card gains "Block large media files" with the number held back on the page and "Load all on this page"; a held-back image or video on the page shows "Click to load", which loads it (one click lets the page's large media through for 5 seconds, and a video you started keeps working when you seek; "Load all" lasts until you leave the site or 30 minutes without use). These allowances belong to the browser's Argus session (the device) and the page's site, and need the browser to use the extension's proxy route; without the extension, held-back media stays broken. Also: after a toggle that half-failed and could not be re-read, the page still reloads when the popup closes, and the extension's `pinned` profile answer ends when its last proxy connection closes.

## 0.15.0 — 2026-11-30

- The list build no longer reports scriptlet and redirect names as missing when they work. On the 48 cached public lists it warned about 71 `+js()` rules and 12 `$redirect` rules; now it reports none. Cause 1: `+js(nofab)`, `+js(noeval)`, `+js(popads.net)`, `+js(popads-dummy)`, `+js(fingerprint2)` and `+js(google-ima)` name uBO's plain-script redirect resources, which uBO also runs as scriptlets; they always ran here, but the check only knew function scriptlets, so the build said "unsupported, nothing injected" (68 rules in uBlock filters, 1 each in Unbreak, Annoyances and AdGuard Annoyances). Cause 2: `$rewrite=abp-resource:blank-mp4` / `blank-js` / `blank-mp3` lost their prefix when converted (as uBO reads them), but the library only knew them with the prefix, so 10 rules (7 EasyList, 2 uBlock Unbreak, 1 EasyPrivacy) really were plain blocks and now serve the neutered media or script; each bare name is now registered next to its `abp-resource:` alias from the library's own alias list, so a refreshed library keeps it (also for a library cached by an earlier version). Cause 3: `redirect=none` / `redirect-rule=none` (uBO's reserved "no redirect" value, 2 rules in uBlock filters, 1 in Quick fixes) was reported as a missing resource although the engine already treats it as uBO does (no redirect, and with a priority it cancels lower-priority redirects); a negative priority (`noopjs:-1`) was also read as part of the name by the check. `+js()` now follows uBO about which resources are scriptlets and which need trust, and the build report and the engine share one rule (`ScriptletPolicy`): only the function scriptlets and the `$redirect` resources uBO's map marks `data: 'text'` (30 of its 49: `nofab`, `noeval`, `popads.net`, `fingerprint2`, `google-ima`, `google-analytics_analytics`, ...) can be injected; a name uBO does not import as a scriptlet (`amazon_apstag`, `chartbeat`, `ampproject_v0`, ...) used to inject here because the engine runs any script resource by name, and is now unsupported and counted as such. `requiresTrust` in the map (`google-ima-dai`, the only one) and the `trusted-*` scriptlets now inject from trusted lists only: a rule of an untrusted list that names one is not given to the engine and the build log and report (`scriptlet_needs_trust`) say it waits for a trusted list, while `$redirect=google-ima3-dai` keeps serving from any list. The map's `data` and `requiresTrust` marks travel with the library as reserved `argus-flag:` aliases: they are never a scriptlet or `$redirect` name, a library that lacks a mark the bundled map holds for a resource gets it per resource (a library cached by an earlier version, a refreshed map or a custom `.json` with some marks missing still needs trust for `google-ima-dai`), and a custom `.json` library cannot mark a resource as a scriptlet the bundled map does not. The same rule applies to every way a scriptlet can reach a page, including the rules the engine cannot hold (generic `##+js()`, rules with modifiers such as `[$path=...]`, AdGuard spellings): they are injected only when the policy lets their own list run them, so `##+js(google-ima-dai)` from an untrusted list and `##+js(amazon_apstag)` from any list inject nothing (they used to). The resource library (bundled, then the cached copy) is now loaded before the first engine key is computed, so a persisted engine is reused at startup whatever the cached library holds, and a library that changes the policy rebuilds from the stored lists without downloading them again (it used to compile twice and force-refetch every list); the engines of profile list sets now run under the same library and rebuild when its policy changes (they had no library). The policy digest in the engine key no longer depends on the Rust release. The converter version went up, so lists are rebuilt once after the upgrade.
- Filter rules with look-around or back-references in their regular expressions now work (31 rules in the default lists: ad-network URL patterns, `removeparam`, and `$replace` for tokopedia and clksz), and seven rules whose pattern was too large to compile now compile. A pattern that would take too long to match is given up, and the rule then counts as absent whether or not its condition is negated (`removeparam=~/re/`, `header=name:~/re/`, `domain=~/re/` and `to=~/re/` no longer act on a give-up): a blocking rule does not block, an exception does not except, nothing is removed. It is logged once a minute and shown as `limit_trips` on the rule. All the work on one request or one response (every parameter, cookie, header, element and playlist segment) shares one allowance of 50 ms plus 50 ms per MiB of body; a URL, header or cookie match gets 100,000 steps, a body match 1,000,000. On response bodies (`$replace`, `$hls`, HTML text) a look-around or back-reference with no upper length is refused with a reason, because its cost cannot be limited. A pattern over 256 KiB compiled is checked when the lists load and compiled again on first use into a 24 MiB cache that drops the least recently used, so the big ones hold no memory until a request needs them; `[\w\W]{14000}` is counted instead of matched (matching it took over a second per element); a big body is searched a window at a time, so one ad in a 3 MB response is still removed. The index keeps these rules out of the buckets every request visits (by page domain, by a token every match contains, or by minimum URL length) and tests them after the cheap checks, so a request that matches none of them costs about what it did before. `$replace` without the `g` flag replaces the first match only in uBlock Origin lists, as uBO does, and every match in AdGuard lists, as AdGuard does; `\$` in the value is unescaped first, so `\$1` is group 1 and `\$\$1` is the text `$1`; `$<name>` works. `[\w-.]` reads the hyphen as a literal, as JavaScript does, and `\s` in the patterns that needed the retry is JavaScript's. The lists are rebuilt once after the upgrade.
- Per-site switches, after uBlock Origin's "My rules", for every profile: `no-popups` (closes every pop-up the site opens, rule or not; clicked links and pop-unders are left alone), `no-scripting` (blocks scripts and workers and adds `script-src 'nonce-...'; object-src 'none'` with the nonce of Argus's own tags, or `'none'`: inline code, third-party frames, Referer-less loads and cached scripts stop too, Argus's own scripts keep working; shows `<noscript>` content; `<object>` and `<embed>` content does not load), `no-remote-fonts` (`font-src 'none'`), `no-cosmetic-filtering` (nothing hidden), `no-csp-reports` and `no-large-media` (see its own entry below). The most specific site wins and an explicit off beats an inherited on; a site Argus is off for is left alone; a flip is saved and live at once, with no rebuild, and a profile without switches costs one atomic read per request and is served exactly as before. A top-level page uses only its own site's switches; a frame uses its own site's, its parent's, and what was recorded for its parent's origin in the last 30 minutes (so nested frames follow the tab; a frame cannot lift a switch and one device cannot evict another's records; a frame the browser sends no Referer for inherits through a per-device record, which every document served under `no-scripting` fills, whatever its headers, markup or redirects say, so that while the device has loaded such a page in the last 30 minutes, cross-site frames that send no Referer, on any site, are loaded with scripts blocked); a script or font request is blocked on the site named by its Referer. While any switch is on, HTML is never kept fresh by the browser: every navigation reaches Argus (an origin's max-age on a page is ignored; sites with no switch still get their 304s and subresources keep their caching). `no-remote-fonts` and `no-cosmetic-filtering` get only that, so their change reaches a page the browser already holds when it next receives a full copy of it (a hard reload does it, as uBO also needs a reload). `no-scripting` is the security boundary and gets the rest: a page it shapes, and any HTML of a host it applies to (`<img>` SVGs and prefetches too), is never stored and is requested without validators (Back reloads it and may lose the instant-back cache, a prefetch does not help; a 304 the origin gives to a request whose validators Argus removed is a 502, every other 304 is the origin's); a 304 can no longer change a stored page's freshness, type or policy; the first response of an origin under `no-scripting` (its own switch, or one a frame inherits) clears its HTTP cache once (`Clear-Site-Data: "cache"`, never storage or cookies; remembered in a fixed-size file in the data directory with a keyed hash, so a restart, a flood of other origins or a change of other switches never repeats it; it is repeated after the profile had no switch on at all, after Argus served or tunnelled that origin while shaping was suppressed (the engine or listener off, Argus off for the site, a bypassed host: the browser may have stored a copy), and when the file is more than 1/8 full); the site's service worker script (its own host, or the host of the page that registers it, never another page's) is replaced by one that removes itself, and its documents unregister the site's workers (offline mode and push stop until the switch is off; its stored data is kept); and a document of such a host that a service worker passes on as a plain fetch gets the host's own script policy too. A site Argus is off for (the per-site switch; only the per-site line in your own rules counts, never a line from a subscribed list, whatever it says (neither a list's `@@||x^$document` nor an exception such as `@@*$domain=x`, as in uBO), and `no-popups` is likewise not lifted by `@@$document`), a host that is forwarded as-is, and everything while Argus is switched off for the listener, is never touched by any of this (no `Clear-Site-Data`, no 502, no stripped headers; while `no-scripting` is on for some site, a frame or document Argus decrypts but does not shape, as during a pause, gets `Cache-Control: no-cache` and nothing else, so a copy a browser stores meanwhile is asked for again and shaped after Argus is back; a tunnelled connection and a host forwarded as-is keep the origin's own caching). A page loaded before a flip, or restored by Back, shows the old state until it is reloaded, and a worker that answers navigations from its own cache only changes at the browser's next check of the worker script (or with the extension's reload). API: `GET /my-rules/switches/site/{host}` and `PUT/DELETE /my-rules/switches/site/{host}/{switch}` (`rules:site` is enough for a real site, so the extension can flip one site; `*`, public suffixes and IPv4 prefixes need `rules:write`; the audit records site, switch and new state; the GET says when `no-popups` is inert because Close pop-ups is off), `GET/PUT /my-rules/text` (uBO "My rules" import and export, merge or replace, unsupported lines reported as skipped, 256 KiB and 4096 sites at most) and `GET/PUT /my-rules/settings`, each with `?profile=`. Without `rules:write` a switch host must be a registrable domain, a full name of two or more labels (`router.lan`), `localhost` or a full IPv4 address, never a bare label such as `lan`. The popup row and the web UI page that use them follow.
- New Filters > Site switches tab: list, add, edit and remove the per-site switches (`no-popups`, `no-scripting`, `no-remote-fonts`, `no-cosmetic-filtering`, `no-csp-reports`, `no-large-media`) of the profile chosen in the navbar, for a site, a parent domain, an IPv4 prefix or every site. "Check a site" shows what is in force for one site and which entry decides each switch, and the tab sets the large-media threshold. `GET /my-rules/switches` returns the table for the API. Lists now count `##+js()` rules left out of the build: a scriptlet that needs a Trusted list is part of the "N need Trusted" figure and shows as "Needs Trusted" in the list's lines (before, it showed as applied), and one the loaded scriptlet library lacks is counted as "N scriptlets missing" on the list card and its page and shows as unsupported. A list stored with an id reserved for your own rules (`\u0000custom`) is dropped when Argus starts, so its text can no longer pass for yours.
- The extension's popup now has a "Switches" card for the page's site: Block pop-ups, Disable JavaScript, Block remote fonts and Disable cosmetic filtering, each showing whether the site or a parent domain (or all sites) sets it. The page reloads when you close the popup, skipping the browser's cache and any service worker, so the first load already follows the new setting (or use "Reload now"). The switches and "Argus on this site" now apply to the profile of the device the browser is on instead of always the default profile; if several devices share the address and Argus cannot tell which one this browser is, the card says so and changes nothing. New `GET /ext/profile` (scope `rules:site`) names that profile: the pinned one once the browser's proxy connections are bound to its session, else the one its pages resolved to, never just the token's profile restriction. Reloads after closing the popup are tracked per popup and survive a background restart.

## 0.14.0 — 2026-11-29

- A page's own hiding rules (site-specific cosmetic and procedural ones, not the generic rules, which no other blocker applies there either) now also reach elements inside shadow roots. Open roots are found by looking at the elements the page adds (declarative roots, `setHTMLUnsafe`, cloned roots included); closed roots created by script are found by a quiet `attachShadow` wrapper that is installed only on pages that have such rules (about 14% of 200 popular sites with the usual lists), keeps the native name, length and descriptor, patches nothing else (`Function.prototype.toString` is untouched) and works only with built-ins captured before the page's scripts run. Closed roots made by the HTML parser (`<template shadowrootmode="closed">`) are out of reach. A page can see the one stylesheet we add to an open root in its `adoptedStyleSheets`; if a component replaces them we add it back after the next change in the page (at most 8 times in 10 s). New in procedural filters: `:is()` with extended arguments (`:is(.a:has-text(x), .b)`), AdGuard `:empty-trimmed`, the old attribute form `[-ext-has="…"]`, `[-ext-contains="…"]` and `[-ext-matches-css="…"]` (read as `:has()`, `:has-text()` and `:matches-css()`), `:matches-css(before, content: …)` with a pseudo-element, wildcard patterns in `:matches-attr()` and `:matches-property()`, regular-expression and chained property names in `:matches-property()` (bounded: 64 names per link, 512 property reads per element, and the selector's time limit applies inside the operator), quoted names in `:remove-attr()` / `:remove-class()`. Each syntax keeps its product's meaning: in AdGuard rules (`#?#`) a `:matches-css()` value without `/…/` is case-insensitive and a `:xpath()` without a target starts at the body, in uBO rules (`##`) the value is case-sensitive and the path starts at the document. The page-side name of the runtime Argus's scripts share is now random for every document (drawn per response like the CSP nonce; it was `__argusRuntime`) and not enumerable; a page can find the property but it never repeats on another page, another site or after a restart, so it cannot be used to recognise a device. The boot script, the scriptlet bundle and the extended-rule script are the same text again (no per-start templating), so their hashes and `/__adblock__/` paths stay stable across restarts; the name reaches them through the page's own config element and the `data-r` attribute of their own `<script>` tags, and the config element and those tags are removed once read (the in-page panel gets its token the same way, in `data-t`). The once-per-document mark is gone, and AdGuard's once-per-window scriptlet guard now keys on that name too (it was a random id per start). A cached page or service-worker app shell that still names an earlier build's `boot.<hash>.js`, `panel.<hash>.js` or `gm.<hash>.js` is now answered with the current script (`Cache-Control: no-cache`) instead of a 404; bundles on disk are no longer written once per restart, and at startup the folder is trimmed to the newest 4096 files. Procedural filters pin `getComputedStyle` and the `textContent` getter before page scripts run; the other functions the engine calls with an element inside a closed shadow root (`matches`, `querySelector(All)`, `closest`, `parentElement`, the writers of an action) stay patchable by a page script that loads late, which can then reach that closed root through its `getRootNode()`: uBO and AdGuard never run inside closed roots at all (they work in an isolated world), closed mode is not a security boundary, and a page script that runs first can wrap `attachShadow` itself. A selector that a generic rule and a site's own rule both have counts as the site's on that site; extended-CSS rules (`#?#`) without a host are generic like the other generic rules and no longer turn the hook on. Exceptions (`#@#`, `#@?#`, also in the user's own rules) now also match AdGuard rules in their rewritten form, and in AdGuard's own lists (`adguard-*` ids, a forced AdGuard format, raw AdguardTeam sources) `##` rules with `:matches-css()` / `:xpath()` read as AdGuard writes them; other lists keep uBO's meaning, and the syntax of a list is never guessed from its content. The converter version went up, so lists are rebuilt once after the upgrade.
- Cosmetic rules in AdGuard syntax (`:matches-css` values, a `:xpath` with no target) now follow what the list is: AdGuard-product builds from `filters.adtidy.org` (`/extension/chromium/`, `/firefox/`, `/edge/`, `/windows/`, `/mac/`, `/android/`, `/ios/`, `/cli/` ...) and raw AdGuard sources read as AdGuard's; the `/extension/ublock/` builds (AdGuard's own translation to uBO syntax) read as uBO's whatever their id. The page token for the panel and the class/id reports is never given to the page: the panel gets a one-shot hand-over instead of a tag attribute, and the reports use the `fetch` the proxy captured before any page script. A rule with only negated hosts (`~a.com##x`) counts as generic, and a user's `site##x` over a list's `##x` counts as the site's own.
- Adblock Plus snippets (`example.com#$#name arg; name2 arg`) now work for the ten ABP names AdGuard implements (`abort-current-inline-script`, `abort-on-property-read`, `abort-on-property-write`, `abort-on-stack-trace`, `json-prune`, `log`, `prevent-listener`, `cookie-remover`, `strip-fetch-query-parameter`, `override-property-read`): each call becomes its own scriptlet and exceptions (`#@$#`) work. Arguments are read the way eyeo's snippet parser does: spaces separate them, only `'` groups (a `"` is an ordinary character), `\n \r \t` and `\uXXXX` (four characters, surrogate pairs join) are escapes, any other escaped character is itself, `;` ends a call, and an unterminated quote or trailing backslash loses only the last call. They are then translated to the AdGuard scriptlet's own parameters: `prevent-listener`'s third argument (a selector) becomes `elements, <selector>`; `override-property-read` values map to `set-constant` values (`emptyArray` is `emptyArr`; only the keywords and whole numbers up to 32767 exist there); `json-prune`'s space-separated stack list becomes one expression and a JSONPath-looking path is forced to the legacy reading; ABP's `setConfigurable` and extra arguments are dropped. A call AdGuard cannot carry faithfully stays unsupported with the reason shown (`cookie-remover` with its repeat flag, `json-prune` placeholder paths like `a.[].b` and `jsonpath()`, `strip-fetch-query-parameter` with a comma or leading slash, `override-property-read` with a string value, a missing required argument), while the other calls of its rule still apply. Scriptlet arguments are now written into rules with one writer that the engine's reader reads back exactly (quotes, commas, edge spaces, empty arguments); an argument with a control character, or one that cannot be written, makes the rule invalid with that reason instead of being cut or shifted, and a line break can no longer start a second rule. This is a behaviour change: until now every snippet needed a trusted list and almost none did anything; a mapped snippet now follows the trust rule of the scriptlet it maps to (the ten above need none), and a snippet nothing implements (neither uBlock Origin nor AdGuard) stays unsupported with that reason. A `#$#` body that starts with a snippet name is a snippet even if it ends in `}`. Filter options written under another name are now accepted: `strict-first-party`, `strict-third-party`, `queryprune` (`removeparam`), `rewrite=` (`redirect=`), `responseheader` (`header`), `beacon` in extended rules (`ping`) and the deprecated `mp4` (`media,redirect=noopmp4-1s`); as in uBO, `strict*` take no `~` or value, `responseheader` and `queryprune` no `~`, `beacon` no value, and `mp4` no exception, `~`, value, other modifier or request type (`media` included). `empty` next to `denyallow` or `to` was lost and is now kept. Rules from raw AdGuard lists are dropped when their pattern (without `@@` and without options) is under 4 characters and they have no options, as AdGuard does. AdGuard's CSS injection under a media query (`example.org#$#@media (min-width: 100px) { .sel { display: none !important; } }`) used to produce a style the page never applied; it now applies in the page, only while the query matches (19 rules on the cached lists). On the 48 cached public lists, one rule uses a snippet (`abort-on-property-read`) and none uses the newly accepted option names, so the gain is for lists written for other blockers. Lists rebuild once after the upgrade.
- Userscripts: the "Inject userscripts" switch is now only in Settings; the Userscripts page shows a notice with a link when injection is off. Settings groups it under its own Userscripts section; blocked-request and service-worker options moved to a Filtering section.
- Filter list conditions (`!#if`) are now evaluated the way the list's own blocker would. In uBlock Origin lists, "Chromium only" and `cap_ipaddress` blocks were skipped and now apply: on the 50 cached public lists that is 9 more network rules, 22 more cosmetic rules and 52 more extended rules (scriptlets, `$ipaddress`, `$permissions`), and 5 fallback lines meant for other browsers no longer apply. Raw AdGuard lists are read as AdGuard for Linux (`adguard`, `adguard_app_cli`) and their `!+ PLATFORM(...)` / `!+ NOT_PLATFORM(...)` hints are honoured; AdGuard's per-product builds from `filters.adtidy.org` are unchanged. As in uBO, a condition with a token Argus does not know keeps both branches, and a hint covers only the line right after it. Changing a list's address to another kind of source rebuilds it. The first start after the upgrade rebuilds the lists once.
- AdGuard scriptlets: all 101 scriptlets AdGuard documents (81 regular and 20 `trusted-*`), with their 369 names and aliases, now work in `#%#//scriptlet()` rules. 46 of them run AdGuard's own code (AdGuard Scriptlets 2.6.0, bundled, never replaced by a library refresh), and 27 more switch to it for rules whose arguments the matching uBO scriptlet reads differently (`set-constant` with a `stack` or `valueWrapper`, `prevent-fetch` with a response config or without a body, `json-prune` with JSONPath or a mode, `remove-attr` without its `applying` flags, `trusted-replace-node-text`, and so on; on the 29 cached public lists that is 802 of 5,711 scriptlet rules, which before ran uBO's scriptlet and dropped the argument). Empty scriptlet arguments now keep their position (`'x', '', 'url'` used to shift `url` one place left). A library refresh that lacks a scriptlet Argus routes rules to gets it from the bundled copy and logs a warning. The once-per-page guard of AdGuard's functions uses a random id, so nothing on the page names Argus, among them `trusted-json-set`, `trusted-prevent-xhr`, `prevent-constructor`, `googletagservices-gpt` and `inject-css-in-shadow-dom`; `call-nothrow` uses uBO's. `trusted-*` ones still need a trusted list. Rules that were listed as unsupported scriptlets are now enforced, exceptions (`#@%#//scriptlet()`) work for them too, and `log-eval`, `log-addEventListener`, `log-on-stack-trace` and `no-topics`, which pointed at uBO scriptlets that no longer exist and did nothing, now run.
- Filtering decisions take much less time per request: extended-rule (`$cookie`, `$removeparam`, redirects, page rules) checks went from about 0.18 ms to about 0.013 ms for a typical request and from about 0.3 ms to about 0.02 ms for a page's response. No behaviour change; only the internal rule log no longer lists `$cookie` rules whose cookie is not present.
- Web UI: every dropdown is now Argus's own (same look and keys as the extension's) instead of the browser's, so the list is styled, never clipped by cards, drawers or dialogs, opens upwards near the bottom of the screen, and Escape closes only the list. The two-step Delete, Revoke and Reset buttons can now be reached by keyboard: Tab moves from the armed button to Cancel, Escape backs out, and they only reset when focus leaves them. Every one of them shows Cancel beside it and names the action ("Delete user?", "Remove list?"), and the row buttons on Users, Profiles and Devices stay where they are while one is armed.
- Traffic page (Overview, after Logs): bytes and speed per device and per host, live, with totals and a speed-now tile, handling per host (Decrypted, Tunnelled, Plain HTTP) and a one-minute graph for a picked device. Click a device to see its hosts and sort by Speed to find a speed test. Pause and Reset counters (with `stats:reset`). The API adds `since`, `totals.up_rate`/`down_rate` over all rows, and `handling` on `top_hosts`.
- Pop-ups and pop-unders: a pop-up a `$popup` rule blocks is now closed instead of left on the block page, and `$popunder` rules work (they were ignored): when a page opens your content in a new tab and sends the old tab to an ad, the ad tab is closed. It needs the Argus browser extension (the Filters page shows "Needs extension" for these rules while none is connected) and never closes anything on a site Argus is switched off for, on a same-site move, or when an exception rule applies. New Settings switch "Close pop-ups and pop-unders that a rule blocks" (on by default; `close_popups` in `PUT /config`).
- Filters page rebuilt with three tabs: Lists, My rules and Test a URL, each with its own address. Lists shows every list with its status, the real rule counts (active, duplicates, invalid, waiting on Trusted) and a row menu with View contents, Update and Remove (Remove asks to confirm in place). A catalogue panel shows the argus-lists subscription (release, last and next check, last error), the catalogue and collections: Recommended and Annoyances & social (the former Strict set), with a preview of what applying changes and a result that names anything the preview did not show.
- Lists: a list's `rule_count` and `duplicate_count` now match its page. The row shows Applied rules (network, cosmetic and enforced extended) and Duplicates (repeats plus rules a shorter rule covers), the same figures as the list page's Applied and Duplicates, instead of a total that also counted covered rules. Applying a collection shows each list once (Added, Turned on or Left alone) and the toast counts the same rows. Unsaved My rules text is cleared only by logging out, not by an expired session.
- List page: every source line of a list with its real line number, what the build did with it (network, cosmetic, extended, duplicate, ignored, invalid with the reason), a summary bar, filters, search, Go to line and `#L123` deep links. Lists of any size scroll smoothly (a 465,000-rule list keeps about 100 elements on the page). Trusted and Type (blocklist or allowlist) are set here; changing the type asks first.
- My rules: the per-line report shows what each rule does. If you leave with unsaved edits you are asked first (links, Back and Forward, reload), and the text is kept in the browser tab for that account only: it comes back after a reload, and is never put over rules that were saved from somewhere else in the meantime (you choose instead), and it is dropped when you sign out.
- Test a URL now uses the live decision, including domain and IP lists (a host listed in a hosts-style list showed as allowed before), names the list a rule comes from when you may read lists, accepts the page that loads the URL for third-party rules, and says when protection is off.
- Upstream TLS fingerprint: new Chrome 151, 153 and 156 emulation profiles, captured from real browsers. Chrome 151 sends the ML-DSA signature algorithms, 153 a GREASE signature algorithm and the `trust_anchors` extension, 156 a new trust anchor list. Until now Argus sent the Chrome 149 handshake for every newer Chrome (a different JA4 than the browser behind it, next to its real User-Agent). A browser version between two profiles uses the profile below it; newer than all uses 156. The BoringSSL bindings are vendored with a patch for this (`vendor/btls-sys`, see `vendor/README.md`); how to add a profile for a new Chrome is in `docs/UPSTREAM-TLS.md`.
- Upstream TLS: a handshake that fails certificate verification while the Chrome 153+ `trust_anchors` extension was sent is retried once without it (Chrome's behaviour; the retry verifies in full again), the host is dialled without the extension for an hour, and the retry is counted in `faults.trust_anchor_retries` of the proxy stats and logged. A host whose plain handshake fails too is not retried for five minutes. Edge 151 and newer use the Chrome 151, 153 and 156 handshakes. The vendored `btls-sys`, `wreq` and `wreq-util` are checked against the crates.io releases in CI (`scripts/verify-vendor.sh`). The image carries the licences of the linked vendored code in `/app/licenses/`.
- Extended rules now take effect: `$redirect` / `$redirect-rule` combined with `denyallow`, `to`, `method` or strict party options serve the named neutered resource (priorities and `@@` exceptions honoured; `redirect-rule` never blocks by itself); `$urlskip` sends a top-level navigation straight to the extracted destination (trusted lists only, as in uBlock Origin; http(s) destinations, chains followed in one redirect, never a loop); `$ipaddress` blocks on the address the connection really uses, before anything is sent, also on pooled connections (also on WebSocket handshakes; not judged, and reported as not enforced, while an upstream proxy is configured); `$cname` rules and `@@...$cname` exceptions apply to the uncloaked name; `@@...$generichide` also switches off the network engine's generic hides. `$genericblock` stays not enforced. `$urlskip` does nothing where Argus is off for the site or an `@@...$document` exception applies, and only for requests that carry Fetch Metadata for a top-level navigation; `$generichide` together with `$specifichide` hides nothing; a `$redirect-rule` held by the network engine answers a block made by an extended rule. The vendored HTTP client gains a per-request connect gate.
- Browser extension UI polish: icons in banners and hints line up with the first line of text, grey text is readable (4.5:1), switches sit beside their labels (disabled ones look disabled), a new dropdown replaces the native selects, radios and checkboxes, the cookie manager, logger and snapshot lists become cards at narrow widths, toasts sit at the bottom (above a drawer's or dialog's buttons), and buttons, dropdowns and segments show a hover background.
- Web UI polish: every icon beside text (banners, token warnings, permission lists, install-plan risks, warnings) sits on the first line of its text at one size and gap; grey text is readable everywhere (4.5:1) and the Settings On and min labels are no longer faded; switches sit beside their labels on Policy and Proxy and the PIN warning is a banner above the PIN field; the DNS cards, dashboard tiles and chart axis, row buttons on Users, Profiles and Devices, session rows, bypass note and Settings width line up; Sessions, Users, Audit, Profiles and the token list turn into cards on narrow screens with every action reachable; the HTTPS mode and the userscript permission choices use a segmented control and switches instead of native radios and checkboxes; clicking a switch's label toggles it, banner buttons line up with the first line of text, every page has exactly one heading, and a collection result now also flags a list that became Trusted when the preview did not say so.

## 0.13.0 — 2026-11-28

- Userscripts now have a master switch. Injection was off by default with no control anywhere, so installed and enabled scripts never ran. "Inject userscripts" is on the Userscripts page and in Settings (`userscripts_enabled` in `GET`/`PUT /config`), applies live, and a warning shows when scripts are enabled but injection is off. It stays off until you turn it on.
- Userscript run counts are real. Every script showed 0 runs because nothing recorded them; the in-page runtime now reports which scripts ran and which threw, and the Userscripts pages show runs, last run and the last error, refreshing while open.
- Filter lists no longer reject valid rules. A `$` inside a regex was taken as the option separator; AdGuard `[$path=…]` / `[$domain=…]` prefixes, `reason=`, `uritransform`, `rewrite=abp-resource:` and substitution-valued options were not understood. On a typical set of 30 lists, rejected rules went from 87 to 0.
- AdGuard page-location cosmetic rules are enforced on their own host and path (they could not be applied before). Extended rules that parse but are not acted on yet report `not_enforced`, and rules that cannot apply to a proxy report `not_applicable`, instead of claiming to be active.
- Cloudflare challenge pages complete again (seen on stackoverflow.com). The `<meta>` Content-Security-Policy rewrite garbled policies written with character references such as `&#39;`, and the browser refused the challenge's script. A top-level page refused by a bot challenge is now passed through unmodified; header-level rules still apply.
- The script policy decodes character references in script and link addresses before judging them.
- Switching Argus off for a site no longer rewrites its pages for blocking. Userscripts, the in-page panel and the stealth shim are still added when they are enabled.
- Extension cookie manager (popup button "Cookies"): browse, search, edit and delete cookies across stores, containers and partitioned cookies in Chrome and Firefox; import with a dry run and export (Netscape, JSON, header, CSV, Playwright, Puppeteer, curl/wget/yt-dlp), optional passphrase encryption; encrypted snapshots with compare and restore; a live activity table; protected cookies and auto-delete. Cookie values never leave the browser.
- Cookie provenance (setting `cookie_provenance`, off by default): for browsers using the extension, Argus records each cookie's name and attributes, where it was set and whether a rule changed or stripped it, so the cookie manager can show where a cookie came from. Values are never recorded; the records are in memory only and are cleared when the setting is turned off.
- Extension "Don't decrypt this site" (popup): tunnels one host untouched, with undo and a reload action, and names the reason when a category, subscription or manual entry already bypasses the site. `GET`/`PUT`/`DELETE /bypass/sites/{host}` with the new scope `bypass:site`. A profile-restricted token can see the state but not change it unless it includes the default profile.
- API tokens page redesigned: pick a purpose, then set permissions as No access / View / Edit per area with a plain-language summary; edit, regenerate (optionally keeping the old secret valid for a grace period) and duplicate tokens; status filter, last-used time and address. `PATCH /tokens/{id}` and `POST /tokens/{id}/regenerate`. A token may only edit or regenerate a token whose access is within its own.
- Catalogue collections: named sets of lists from the signed catalogue that can be previewed and applied in one step (`annoyances-social` is the former Strict set). The argus-lists subscription status (release, last and next check, last error) is in `GET /lists/catalogue`, and failed checks are logged as warnings.
- Rule viewer API: `GET /lists/{id}/lines` and `GET /rules/custom/lines` return every source line of a list with what the build did with it (network, cosmetic, extended and its state, duplicate of or covered by another list, disabled, unsupported, invalid with the reason), paged and searchable. List reports carry real source line numbers, a `redundant` flag for lists fully covered by others, and `attention` only for invalid rules. `POST /rules/validate` agrees with the build. The Filters page that uses this follows in the next release.
- Text and control-border colours in the web UI and the extension were raised to pass a contrast audit in both themes.
- Upgrade notes: the first start rebuilds and re-downloads every list once. Extension tokens issued before this release lack `bypass:site`, so "Don't decrypt this site" asks you to sign in again. Tokens carrying `bypass:site` cannot be read by older releases (this matters only on a downgrade). Cloudflare may still show its interactive check when your browser is newer than the newest emulated profile (Chrome 149); "Don't decrypt this site" works around it. Pages from sites that send `Cache-Control: no-transform` (Wikipedia, LinkedIn) are still not rewritten, because `respect_no_transform` is on in the shipped configuration.

## 0.12.0 — 2026-11-27

- Extension element picker ("Block an element" in the popup): hover to highlight, click to select; a panel in a closed shadow root offers selectors from specific to broad with a slider, a live preview with a match count, this site or all sites, and for images, frames, media and scripts a network rule for the resource. Saves `site##selector` or `##selector`. Esc cancels. Injected on demand with `scripting` and `activeTab`; the script never holds the token and the background accepts a save only from the armed tab (expires after 5 minutes or when the picker closes) with a trusted click.
- Extension zapper ("Zap elements"): click to remove elements for this page view only; nothing is saved; Undo, Esc exits.
- Extension popup lists your rules for the site with Remove and "Reset all rules for this site", and each third-party domain in "Blocked on this page" gets Block / Default / Allow (`||host^$domain=site`, `@@||host^$domain=site`).
- `POST /ext/rules` also accepts one plain element-hiding rule `domain##selector` (registrable domains) or `##selector` for all sites, at most 1 KB. No procedural or extended syntax (`:has-text`, `:xpath`, `:style`, `:remove`, `:upward`, `:matches-css`, `:-abp-*`, `:has`), exceptions, scriptlets or HTML filters; an all-sites selector needs an id, a class or an attribute value on its last compound and cannot be a bare tag or `*`. Removal is held to the same check.

## 0.11.0 — 2026-11-27

- Extension logger page (popup button "Open logger"): the requests of a tab with time, status, URL, type, rule and list; tab selector, search, filters (first/third party, blocked, allowed, redirected/modified, your rules, type), pause, clear and copy as text; recent history per tab is kept in `storage.session`. A row opens "create rule": block or unblock, this site or everywhere, exact URL, path prefix or whole host, third-party only, important, with the rule text editable before saving.
- New `GET /ext/log?since=` (scope `logs:read`, `X-Argus-Session`): the extension session's own requests with full URL, outcome, matched rule and list; bounded ring per session, never another session's. Blocked requests the proxy aborts are now attributed exactly from it; `GET /stats/blocked/recent` stays as the fallback for an older proxy.
- New scope `rules:ext` (User role, extension tokens): `POST /ext/rules` adds or removes one validated network rule in the custom rules (audited, rebuilds the engine) and `GET /ext/rules?site=` lists the rules that mention a site. It cannot read or replace the custom rules. Extension tokens now also carry `rules:ext`; an older token needs signing in again.
- Extension popup "Actions | Statistics": blocked since install, blocks by category (Ads, Trackers, Social, Annoyances, Malware/Security, Other) and a 7 days / 30 days / 12 months chart with a category picker; the domains card reads "N of M domains blocked".
- `GET /stats/filter` adds `lifetime_total`, `lifetime_blocked` and `lifetime_by_category`; `GET /stats/timeseries` adds `d7`, `d30` and `m12` (UTC days and calendar months, by category). The history is persisted in `stats-history.json` in the filter data directory (saved every 15 s when it changed and at shutdown, 400 days of daily buckets) and survives restarts and statistics resets. Categories come from the signed catalogue; blocks by your own rules, or whose list cannot be found, count as Other.

## 0.10.0 — 2026-11-27

- Extension popup: "Blocked on this page" (count and share of requests), the domains the page connected to with blocked/allowed counts, and the proxy's blocked/total since start. The toolbar badge shows the page's blocked count (its colour still shows the certificate state; `!` for a problem). Counters are per tab, reset on navigation, kept in `storage.session`. Requests the proxy aborts (default `block_response = fail`) are attributed through `GET /stats/blocked/recent`; unexplained network errors are not counted as blocks.
- Extension popup: "Argus on this site" switch (per registrable domain) using the site exceptions, with a reload offer. The popup now re-reads every card when the active tab navigates or changes (previously only the route line did), and drops late answers for the old page.
- New scope `rules:site`: switch ad blocking off or on for one site (`GET`/`PUT`/`DELETE /rules/site-exceptions/{site}`, `GET` is new), without access to the rest of the rules. Part of the User role; `rules:write` still works on all three, `GET` also accepts `rules:read`.
- Extension tokens now carry `logs:read`, `userscripts:bridge`, `stats:read` and `rules:site`. An older extension token gets a "Sign in again" notice in the popup; signing in replaces and revokes it.
- Blocking profiles are gone (`GET`/`PUT /api/v1/lists/profile` and the Filters-page card): every list is now just a list you can enable, disable or remove. The lists that used to be Strict-only (AdGuard Annoyances and Social Media, EasyList Cookie, Fanboy Social, uBO Annoyances, Argus Extra Trackers) are ordinary catalogue lists you can add and enable.
- Lists come from the signed argus-lists catalogue; none are compiled in any more. A signed snapshot of the catalogue ships with the binary and is used (verified like a download) until a cached or fetched release is available, so a first start with no network still has its lists. A cached or newer release always wins.
- A fresh install gets the catalogue's recommended lists (`default_enabled`) once, enabled; an existing install is not changed. Any list can be removed and never comes back, across restarts and catalogue updates.
- Catalogue API: `GET /lists/catalogue` serves the signed catalogue only; entries report `installed`, `default_enabled` and `trusted` (`added`, `profile` and `source` per entry are removed). The Add-list picker shows the lists not yet installed, grouped by category, and marks recommended ones.
- Parity harness: the `argus-strict` shard and column are removed.

## 0.9.3 — 2026-11-27

- Domain-set compression: a plain `||host^` rule is dropped at build time when a shorter suffix rule from any list already covers it (exact `|scheme://host^` rules are never touched). Decisions and attribution are unchanged; the count is reported per list as `compressed` (list report, build summary, Filters page). On HaGeZi Pro+Ultimate with EasyList and EasyPrivacy the set shrinks from 338k to 311k entries.

## 0.9.2 — 2026-11-27

- Signed catalogue entries with `profile: "default"` (Argus Base) are added and enabled once on every install after the verified catalogue loads; the offered ids are kept, so a list you remove or disable stays that way. Strict never touches them. The Filters page badges them "Argus default".

## 0.9.1 — 2026-11-27

- A blocked fetch of an extensionless script URL (e.g. gtag/js) gets the script JS stub when that exact URL is stubbed as a script.
- Parity harness: slow network failures are excluded from scoring.

## 0.9.0 — 2026-11-27

- Opt-in Strict blocking profile (Filters page, `GET`/`PUT /api/v1/lists/profile`): adds AdGuard Annoyances and Social Media, EasyList Cookie, Fanboy Social, uBO Annoyances and every signed `profile: strict` entry (Argus Extra Trackers). It blocks more and may break sites (fix with per-site allow rules). Applied live and persisted; switching back removes only what Strict added. Default is unchanged.
- Catalogue entries carry an optional `profile` field; `strict` entries are never seeded.
- Parity harness: informational `argus-strict` shard and column (not part of the verdict).

## 0.8.6 — 2026-11-27

- A blocked fetch of a .js URL whose script request is stubbed now gets the same stub (anti-adblock size checks).

## 0.8.5 — 2026-11-27

- AdGuard bare-host root exceptions (HTTPS-filtering-off workarounds) are dropped.
- Scriptlet resources: bundled copy installed at startup; uBO pinned via git refs instead of the rate-limited GitHub API.

## 0.8.4 — 2026-11-27

- Generic `$redirect` rules from AdGuard lists now block instead of serving a stub, matching uBO.
- Parity harness: script-only canary for AdGuard on Firefox.

## 0.8.3 — 2026-11-27

* CNAME uncloaking, as uBlock Origin does on Firefox. A request that passes the filters is judged
  again under the canonical name its host resolves to, so `cmp.osano.com` (a CNAME of a
  CloudFront host EasyPrivacy blocks) is blocked. The name comes from the answer Argus already
  fetches to connect (no extra lookup) and is cached with the addresses. Skipped, as in uBO, for
  the page's own host and documents, aliases on the same site, requests an exception rule
  allowed, and names on the ignore list. Blocks are logged with the rule `cname:<name>` and
  answered per `block_response`. Opaque tunnels (no-decrypt bypass, fail-safe) are checked by
  canonical name too. New Settings section "CNAME uncloaking" (`[adblock.cname]` in
  settings.toml, live): on/off, ignore list, same-site, exceptions, page itself, TTL (uBO's
  `dnsCacheTTL`, 600 s) and full-URL replay (off). Every default matches uBO's.

## 0.8.2 — 2026-11-27

* Fresh installs now also enable AdGuard's recommended lists (Base, Tracking Protection, URL
  Tracking, Mobile Ads) on top of uBO Lite's defaults. This covers OEM telemetry, mobile ads and
  email/video trackers. Existing installs are unchanged.
* Parity harness: fixed the Firefox canary (cross-realm TypeError) and the canary hosts.

## 0.8.1 — 2026-11-27

* Upstream failures now look like a direct connection's. A host that does not resolve, refuses or
  resets the connection, fails its TLS handshake or times out used to get a synthesized 502/504
  inside the intercepted tunnel, so a page's `fetch` resolved and counted the dead host as
  reachable (ad-block tests scored Audio Ads, OEM Vendors and Mix too low). With
  `proxy.block_response = "fail"` (the default) every non-document request, WebSockets included,
  now fails as a network error (HTTP/2: that stream is reset; HTTP/1: the connection is closed).
  Documents keep the error page, fault counters and the circuit breaker still count the failure,
  and the request log keeps the entry with its reason. A plain `CONNECT` to a name that does not
  resolve gets a 502 (the browser reports a tunnel failure). `"synthetic"` restores the 502/504
  answers for every type, for debugging.
* Under `block_response = "fail"`, a `$redirect` match on a `no-cors` fetch/XHR/beacon
  (`Sec-Fetch-Mode: no-cors`, `Sec-Fetch-Dest: empty`) is aborted (logged as aborted) instead of
  answered with the stub: the response is opaque to the page, and uBO on Firefox ends up failing
  these. Cors-mode fetch/XHR and script, image and other element loads still get the stub.

## 0.8.0 — 2026-11-27

* Blocked requests now fail like a network error (`proxy.block_response = "fail"`, the default;
  Settings, applied live), as with an extension blocker, so page scripts and ad-block tests no
  longer count a blocked resource as loaded. Scripts, fetch/XHR, styles, pings, media, fonts,
  objects and WebSockets are aborted (HTTP/2: only that stream is reset, with CANCEL; HTTP/1: the
  connection is closed); documents keep the block page, frames a blank page and images a 1x1 GIF.
  `"synthetic"` restores the old always-succeeds answers. A public name that resolves to 0.0.0.0,
  `::` or loopback (a DNS sinkhole) is aborted too and logged as `sinkholed-upstream`. The request
  log shows each block's outcome (`aborted` or `synthetic`).
* Upstream DNS (new DNS page): AdGuard Home-style upstreams with plain, TCP, DoT, DoH, DoH3, DoQ
  and DNSCrypt (`sdns://`), per-domain `[/domain/]` rules, load-balance/parallel/fastest-IP modes,
  bootstrap, fallback and private reverse resolvers, a cache with TTL bounds and optimistic
  serve-stale, DNSSEC, ECS and an AAAA toggle. Live RTT/health and a Test upstreams button. Empty
  keeps the system resolver.
* Trusted lists: the signed catalogue marks the uBlock Origin lists and AdGuard Base as trusted, so
  `trusted-*` scriptlets (YouTube, anti-adblock `rpnt` rules) now run. Existing installs are
  migrated by URL. Fresh installs get uBO Lite's default lists.
* Scriptlets: AdGuard scriptlet names map to uBO's (about 550 more rules work); generic `#%#` and
  `#$#` rules inject instead of being treated as CSS; `:style(remove: true)` removes. Scriptlets and
  hiding now reach about:blank, srcdoc and blob frames. No-transform pages are filtered and the
  service-worker guard is on by default.
* `$popup` rules apply to new tabs the extension reports; `@@` exceptions override extended block
  rules (except `$important`); CSS-initiated requests are attributed to their page.
* Extension: the popup's "Intercepted" status now reflects whether this tab actually went through
  Argus (needs the new `webNavigation` permission).
* CI: an adblock parity harness scores Argus against uBO Lite, uBlock Origin and AdGuard on five
  test sites (weekly); faster CI and image builds.

## 0.7.0 — 2026-11-26

* Element hiding: uBO's procedural engine (`:has`, `:has-text`, `:upward` and the rest)
  runs in the page and re-runs, throttled, as the page changes. Each selector is its own rule, so
  one bad selector no longer drops its neighbours, and exceptions (`#@#`, `$elemhide`,
  `$generichide`) are honoured per selector.
* Redirect resources: uBO's full set of stand-in resources is bundled, with AdGuard's names as
  aliases and 10 AdGuard-only resources added, so `$redirect` rules in the default lists no longer
  fall back to plain blocks. Refreshes are pinned and validated.
* `$removeparam`: regex, negated and bare forms are supported. A new service-worker guard
  (Settings, off by default) stops sites' service workers from serving pages Argus never filtered.
* Stealth mode (Settings, off by default), using AdGuard's options and defaults: hides the
  referrer and search queries, sends Do Not Track and Global Privacy Control, removes X-Client-Data,
  and can shorten third-party cookie lifetimes, reduce the User-Agent and strip tracking
  parameters. `$stealth` exception rules are supported.
* Extension: routing fails closed. While the proxy toggle is on, the browser never silently goes
  direct; if Argus is unreachable the popup says so and offers to turn the proxy off. Sessions
  resume across background-worker and Argus restarts, and private windows get their own session.
* Request log: every request Argus answers itself is now logged too (its own page assets, stand-in
  redirects, script-policy and destination-policy blocks, service-worker refusals). Argus's own
  assets are marked `internal`. The log size is a setting (Settings → Timeouts and limits,
  100–500,000 entries, default 1000) and changes take effect immediately.

## 0.6.2 — 2026-11-25

* Extension (Chrome): no more native proxy sign-in prompt after the browser restarts the
  extension's background worker. A challenge from the extension listener waits for the session to
  reconnect (up to 10 s) and is cancelled rather than handed to the browser; host names are
  compared case- and bracket-insensitively. Sign-out always completes: the token is forgotten
  first, the proxy setting is cleared, and the server-side revoke is best effort (3 s), so the
  address and other settings can be changed again.

## 0.6.1 — 2026-11-25

* The previous upstream client is removed. With browser-like connections off, Argus uses the same
  client without the browser fingerprint (WebSockets too).

## 0.6.0 — 2026-11-25

* Upstream proxy (Settings, off by default; `proxy.upstream.proxy`): Argus can send everything it
  connects to through another proxy, HTTP `CONNECT` or SOCKS5, with an optional username and
  password. DNS lookups stay on Argus: it resolves and vets each target itself (private, reserved
  and its own addresses are still refused) and sends the proxy only that IP, never a name. TLS
  and `Host` still use the name. Web requests, WebSockets, userscript requests, certificate and
  EV probes, passthrough tunnels, and Argus's own fetches (filter lists, bypass lists and the
  root store, extension downloads, userscript imports) all go through it, and nothing connects
  directly while it is on. The fetches keep their destination checks and certificate
  verification and pinning, and follow a settings change on the next request. The proxy itself may be on a private network but never one of Argus's own listeners.
  A Test button checks it (one at a time, ten a minute per token; failures report one generic
  message, the reason goes to the log). The password is write-only (the API reports `set` or
  `unset`) and is kept only while the type, host and port stay the same: change any of them and
  the username and password must be entered again, so saved credentials are never sent to
  another address.
  While it is on and browser-like connections are off, the plain wreq client replaces the
  rustls one (only wreq resolves names locally before tunnelling).
* Browser-like upstream connections (Settings, on by default; `proxy.upstream.browser_like`):
  Argus connects to sites with the TLS and HTTP/2 fingerprint of the browser behind each request
  (Chrome, Edge, Firefox or Safari, chosen from its client hints and User-Agent) and forwards the
  browser's headers untouched and in order. Certificates are still verified against Argus's
  trusted roots inside the handshake. Switching it off uses the previous client, kept for one
  release. WebSockets use these connections too (see below).
* Upstream connections of the browser-like client are now pooled per downstream connection (and
  closed with it), so many browsers no longer share one connection to a site. TLS sessions are
  resumed per device, never across devices.
* A request that fails before any response arrives on a stale upstream connection is retried once
  on a fresh connection, for bodies of up to 64 KiB. Non-idempotent requests (POST and the like)
  are retried only when the site provably never processed them (a refused stream, or nothing was
  sent); idempotent ones (GET, HEAD, OPTIONS, PUT, DELETE) also after a reset or GOAWAY before any
  response. Streamed bodies, timeouts and certificate errors are never retried.
* WebSockets use browser-like connections (when `proxy.upstream.browser_like` is on): the upgrade
  goes out with the TLS fingerprint of the browser behind it (HTTP/1.1 ALPN, as a browser's
  WebSocket connection), the certificate is verified inside the handshake, and the handshake
  headers (Origin, Sec-WebSocket-Protocol, Sec-WebSocket-Extensions, cookies) are forwarded
  untouched and in order. Connections are grouped per downstream connection, TLS sessions
  resumed per device, and the upstream proxy and destination policy apply as for requests.
  Frames are still relayed untouched, so permessage-deflate stays consistent end to end.
* Fixes: typing the proxy port as the Argus address reaches the web UI (with the same client and
  bind restrictions as self-routing); the extension tells a missing server listener from a pending
  connection and links to its setup, which the web UI can turn on; token lists hide revoked tokens
  (`include_revoked=true` shows them) and dead tokens are purged hourly and at startup; upstream
  request errors are logged at `warn` with their full cause; host-blocked sites get the block
  response instead of a certificate (EV) probe.

## 0.5.0 — 2026-11-24

* Userscript `@include`/`@exclude` regexes now follow JavaScript semantics (lookaround and
  backreferences work); a pattern that cannot be compiled fails safe and matches nothing. The
  userscript UI words external libraries more clearly.
* Requests addressed to Argus itself now reach its web UI through the proxy instead of a `403`,
  limited to the bound browser (extension listener) and to permitted clients.
* Extension sign-in: the extension signs in against Argus and mints its own API token
  (`POST /api/v1/auth/extension-token`); it revokes it on sign-out (`DELETE /api/v1/tokens/self`).
  Chrome requests per-host permissions at runtime. Script login consent is derived from the
  recorded per-host grants.
* Extension redesign, plus a Browser extension page in the web UI.
* Tokens: expiry presets or a custom date (`expires_at` in the API) and a compact scope table.
* "Argus" is capitalized consistently in user-visible text.

## 0.4.0 — 2026-11-24

* Extension bridge: the Argus extension can connect to the proxy (`GET /api/v1/ext/channel`, token
  scope `userscripts:bridge`). A new extension-only proxy listener (`proxy.ext_port`, Settings in the
  web UI, off by default, applied live) answers `407` to anything without the extension's session
  credentials (`Proxy-Authorization: Basic ext:<sid>`); a connection that authenticates, and every
  document decrypted on it, is bound to that browser's session. No client address and no request
  header is used; normal ports never answer this `407`, and the transparent listener does not bind.
  The extension has a "Use Argus in this browser" switch (Chrome: `proxy.settings`; Firefox:
  `proxy.onRequest`, with per-container and private-window switches and per-store credentials) and
  answers only that listener's `407`. Unbound pages behave exactly as before: no `Server-Timing`
  entry, no per-document record.
* Revoking a token, expiring it, or disabling or deleting its owner closes its live extension
  channels and drops the proxy connections they authenticated (within half a second); the channel
  also re-verifies its token every three pings.
* A slow page can no longer corrupt or stall a relay: a full job queue fails that job with an error
  and tells the extension to cancel, and never delays pongs or other jobs.
* Credentialed requests go through the browser only for hosts Argus decrypts and that are public:
  bypassed, passthrough, Extended Validation (tunnelled), loopback, private and link-local targets,
  and `redirect: "manual"` calls use the script's own jar. Every hop must arrive on a connection
  that authenticated as the job's session. Relay authority comes only from per-host permissions
  (never `<all_urls>`, `*://*/*` or public suffixes); the options page button that asked for all
  sites is gone. Public suffixes are no longer offered as host grants.
* A relayed response that redirects is checked by the proxy before the browser can follow it:
  the target must pass `@connect`, the session's permissions, the public-host and bypass rules,
  the fail-safe and the Extended Validation setting, or the response becomes a `502` without
  `Location` or `Set-Cookie`. Hosts Argus would tunnel (EV with "do not decrypt EV sites" on) are no
  longer relayed to at all.
* The extension listener also speaks SOCKS5 (username/password only), which Firefox uses so that
  every container's connections carry their own store credentials; no identity is placed in any
  request, so none can reach an origin through a tunnelled host. The extension works in Firefox
  again (its explicit CSP no longer upgrades the channel to `wss://`, and the store-relay listeners
  register).
* Hardening of the bridge: a public `mdoc` plus a script token no longer lets another browser,
  container or unauthenticated connection use a document (relays go to the jar, `menu/sync` and
  `menu/wait` are refused); redirects with an empty, doubled or unparsable `Location` are refused;
  relays require a decrypting extension listener and never target Argus's own console or panel;
  revocation also ends upgraded WebSockets; the SOCKS5 handshake has one deadline and refuses
  hosts that do not normalise.
* Real-browser suites (`crates/e2e-browser/tests/extension_chromium.rs`, `extension_firefox.rs`) run
  the built extension against a real Argus process; they are opt-in (`ARGUS_EXT_E2E=1`) and have
  their own CI shard.
* Relays for Firefox containers and private windows use that store's cookies (the fetch is made
  without the default store's, the store's go in per hop and `Set-Cookie` is written back to it);
  menus and documents are scoped to the store. Chrome's incognito windows are served by a second
  (`split`) extension instance with its own session and cookie jar.
* Userscript menu commands are listed and triggered from the extension popup; for pages opened in
  that browser the in-page button is not mounted, and it comes back when the extension is not
  serving the page. A freshly shown or re-attached badge ignores clicks for 300 ms.
* Scripts approved for browser logins (`browser_cookies`, granted only during review, off by
  default) send non-anonymous `GM_xmlhttpRequest` and `GM_cookie` through the extension, with the
  browser's real cookies (never HttpOnly ones). Every hop is checked against the script's `@connect`
  by the proxy; requests and approvals are audited. Without the extension the script's own cookie
  jar is used and its page shows "browser logins unavailable".
