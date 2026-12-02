# Rust MITM Proxy with Adblocking and Userscript Support

A high-performance, production-ready MITM proxy written in Rust with comprehensive adblocking (AdGuard/uBlock Origin feature parity) and Greasemonkey-compatible userscript execution.

## Features

### Core Proxy (Phase 1 - v0.1.0)
- HTTP/1.1 and HTTP/2 support
- MITM TLS interception with on-the-fly certificate generation
- Certificate caching (30-day TTL, 1-hour idle eviction)
- Connection pooling and graceful shutdown
- Request/response pipeline architecture

### Advanced Protocols (Phase 2 - v0.2.0) ✅
- WebSocket proxying with bidirectional frame forwarding (feature `websockets`, on by default), filtered like other requests
- Bypass for confidential sites (banking, health, government, pinned apps, ...): never intercepted, with first-party signed lists (fail-safe until they load), custom entries and subscriptions; see [docs/BYPASS.md](docs/BYPASS.md)
- Transparent-gateway mode (Linux): redirect TCP 80/443 to a second listener, no client proxy settings; see [docs/TRANSPARENT.md](docs/TRANSPARENT.md)
- TLS passthrough list (`proxy.tls_passthrough_hosts`) for certificate-pinned apps, in both entry modes
- HTTP/3 and QUIC are **not** intercepted: `Alt-Svc` is stripped so browsers stay on TCP (reject UDP/443 in transparent mode)

### Adblocking Engine (Phase 3 - v0.3.0) 🚧
- ✅ Core filter engine with adblock-rust integration
- ✅ Network request blocking with AdBlock Plus syntax
- ✅ Filter list management (EasyList, EasyPrivacy, AdGuard Base & Tracking Protection)
- ✅ Auto-downloading filter lists from URLs
- ✅ Statistics tracking (blocked requests, by type, top domains)
- ✅ AdGuard syntax extensions: `$removeparam`, `$removeheader`, `$replace`
  - `$removeparam` - Remove query parameters from URLs (supports regex)
  - `$removeheader` - Remove HTTP headers from requests/responses
  - `$replace` - Content replacement with regex (10MB limit, text only)
- ✅ Cosmetic filtering (element hiding and CSS injection)
  - Element hiding rules (`##`, `#@#`) for standard CSS selectors
  - Extended CSS selectors (`#?#`, `#@?#`) with `:has()`, `:contains()`, `:xpath()`, etc.
  - CSS injection rules (`#$#`, `#@$#`) for style modifications
  - Domain-specific and exception rules
  - Injected into HTML responses via the MITM proxy (streaming, gzip/br aware), with a
    dynamic class/id helper and a procedural-filter evaluator (`:has-text`, `:matches-css`, …)
- ✅ Scriptlet injection (`##+js(...)`): uBlock Origin's scriptlets are fetched at runtime,
  converted to adblock-rust resources (parsed with a real JavaScript parser and validated; a
  resource that fails is dropped and listed in `GET /engine/status`), and cached under
  `data/filters`; the default build also embeds a copy (see below).
  Configurable (or disabled with `""`) via `[adblock] scriptlet_resources_url`.
- ✅ Custom user rules: block/allow (`@@`)/cosmetic rules editable in the Web UI, compiled into
  the engine alongside subscribed lists
- ✅ Filtering across HTTP/1.1, HTTP/2 and WebSocket (HTTP/3/QUIC traffic is not filtered; see above)
- ✅ Scriptlet injection (`#%#`, `#@%#`)
  - JavaScript injection for complex filtering scenarios
  - Built-in scriptlet library (abort-on-property-read, set-constant, remove-class, etc.)
  - AdGuard and uBlock Origin syntax compatibility
  - Exception rules for disabling scriptlets

### Userscript Engine (Phase 4 - v0.4.0)
- Userscripts injected per document (see [Userscripts](#userscripts)), run in the page
- GM_* / GM.* API: values, XHR (under the destination policy and `@connect`), styles, resources
- Capability tokens, same-origin checks and server-side grants (no isolated world: see the hostile-page notes)
- Two-step install with approval, update checks with re-approval, storage view, export/import

### Web Management UI (Phase 5 - v1.0.0)
- Leptos-based WebUI on port 3000
- Authentication with bcrypt + JWT (httpOnly cookies)
- Real-time statistics and request logging
- Filter list and userscript management
- CA certificate download

## Security Features

- **CA Key Encryption**: Private key encrypted at rest (age + Argon2)
- **V8 Sandboxing**: Separate process + seccomp-bpf syscall filtering
- **SSRF Protection**: Blocks RFC1918, link-local, metadata IPs, DNS rebinding
- **ReDoS Protection**: Regex complexity validation + compilation timeouts
- **Circuit Breakers**: Prevent cascading failures (5 failure threshold)
- **Memory Pressure Monitoring**: Load shedding at 2.0GB warning, 2.5GB critical
- **Rate Limiting**: IP + username + global limits
- **TLS Hardening**: TLS 1.3 preferred, AEAD ciphers only

## Performance Targets

- **Latency**: <10ms overhead (basic), <80-100ms (with userscripts)
- **Throughput**: 10,000+ requests/second
- **Memory**: 2.5-3GB with 10,000 connections
- **Startup**: <5 seconds
- **Binary**: <50MB (static)
- **Docker Image**: <100MB (Alpine-based)

## Quick Start

### Prerequisites
- Rust stable (pinned via `rust-toolchain.toml`; MSRV 1.88+)
- Docker (optional, for containerized deployment)

### Build from Source

```bash
# Clone the repository
git clone https://github.com/metril/argus.git
cd argus

# Build release binary (HTTP/1.1, HTTP/2, and WebSockets)
cargo build --release --features websockets

# Build with adblocking support
cargo build --release --features "websockets,adblock"

# Build with every feature (WebSockets, userscripts, Web UI)
cargo build --release --features full

# Run the proxy (the prebuilt binary / Docker image enables the full feature set)
./target/release/argus
```

### Docker Deployment

```bash
# Run the published image (set ARGUS_VERSION to pin a release, e.g. 0.1.0)
docker compose -f compose.yaml up -d
```

To build the image locally instead, run `docker build -t argus .` and start it with
`ARGUS_VERSION=local docker compose -f compose.yaml up -d` after tagging it
`docker tag argus ghcr.io/metril/argus:local`.

### Upgrading from "adblocker"

The product was renamed to Argus. Existing installs keep working: the old `adblocker.redb`
database in the data directory is renamed to `argus.redb` on first start, the existing CA
certificate and key are reused as-is (never regenerated, so trusted devices stay trusted), and
legacy `ADBLOCKER_*` environment variables are still accepted (with a one-time deprecation
warning) when the `ARGUS_*` one is unset. Browser sessions are signed out once, and the metrics
are now named `argus_*`. The image moves to `ghcr.io/metril/argus`.

### Security defaults

The proxy only serves private/local client addresses (`proxy.allowed_clients`) and never connects
to loopback, link-local/metadata or its own listeners (`proxy.block_private_destinations`,
`proxy.allowed_destinations`). The check runs on the resolved address that is actually dialled, so
DNS rebinding cannot bypass it. Inside an intercepted TLS connection a request for another host is
answered `421 Misdirected Request` unless the connection's certificate covers that name.
Address-only caveat: names are checked when they resolve, so a name that resolves to one of the
proxy host's own interface addresses is refused on the proxy's own ports only.

### DNS resolution

Every name the proxy dials (intercepted HTTP, CONNECT and transparent tunnels, WebSocket) and
every control-plane fetch (filter lists, resources) is resolved through one caching resolver
(`[dns]`): TTL-clamped, single-flight, and the destination policy is applied to the cached
addresses on every use (control-plane fetches keep their own, stricter policy). Only NXDOMAIN and
"no records" answers are cached negatively (`negative_ttl_secs`); timeouts (retried once),
SERVFAIL and I/O errors never are. When the resolver answers "does not exist", the operating
system resolver is asked once before the lookup fails, so names only the OS knows (mDNS `.local`,
NSS sources) still work; the policy judges those addresses too. This is the same on every path.
Failures (upstream timeouts and errors, DNS failures, refused destinations) are counted in
`GET /api/v1/stats/proxy` (`faults`) and summarized in one warning per 10 s.

### Getting started (end-to-end)

The ports: **8080** (explicit proxy: HTTP and HTTPS via CONNECT), **3000** (Web UI + API) and **3129** (transparent mode, `proxy.transparent_port`; unset to turn it off). Transparent mode needs `network_mode: host` and an nftables redirect on the gateway: see [docs/TRANSPARENT.md](docs/TRANSPARENT.md). Ports, passthrough hosts and the access lists can be changed in the web UI without a restart; they are saved to `/app/data/settings.toml` (`CONFIG_OVERLAY_PATH`), not to the read-only shipped config. A taken port no longer stops startup: the proxy listener shows as down with the error, and the web UI moves to the next free port and logs the URL.

1. **Start it** — `./target/release/argus` (or `docker compose up -d`).
2. **Create your account** — open `http://localhost:3000` and register. The **first** user
   registered automatically becomes the admin.
3. **Install the root CA** — in the Web UI go to **Settings → CA Certificate → Download CA
   Certificate**, or fetch it directly from any device at `http://<server>:3000/api/v1/ca.crt` (this
   endpoint is public so phones and other machines can grab it by URL). Then trust it so MITM'd
   HTTPS pages validate:
   - **macOS**: open the downloaded file → add to the **System** keychain in Keychain Access →
     double-click it → expand **Trust** → set **When using this certificate: Always Trust**.
   - **Chrome/Edge**: Settings > Privacy and security > Security > Manage certificates
   - **Firefox**: Settings > Privacy & Security > Certificates > View Certificates > Authorities > Import
   - **Linux**: `sudo cp argus-ca.crt /usr/local/share/ca-certificates/ && sudo update-ca-certificates`

   Full per-OS/browser instructions: [docs/CA-INSTALLATION.md](docs/CA-INSTALLATION.md).
4. **Point your device/browser at the proxy** — set **both** the HTTP and HTTPS proxy to the
   server on port **8080** (SOCKS not supported). The proxy binds `0.0.0.0`, so from another
   machine use the server's LAN IP (e.g. `192.168.1.50:8080`), **not** `localhost`.
   - **macOS**: System Settings → Network → (your interface) → Details → Proxies → enable **Web
     Proxy (HTTP)** and **Secure Web Proxy (HTTPS)**, both `Server: <server-ip>`, `Port: 8080`.
5. **Manage blocklists** — the catalogue's recommended lists (EasyList, EasyPrivacy, AdGuard Base/Tracking, ...) are
   seeded once and downloaded automatically; add your own under **Filters**. Lists are **persisted**
   in the local database and survive restarts, and the engine recompiles automatically when you change them.
6. **Verify it's working**:
   - `curl http://<server>:3000/api/v1/health` returns `{"status":"healthy",...}`.
   - With your device browsing through the proxy, the **Requests Checked / Blocked** counters on
     the **Filters** page climb, and the proxy logs show per-connection lines.
   - **#1 gotcha:** if HTTPS pages error with a certificate warning, the CA from step 3 isn't
     trusted yet — that's almost always why "the proxy doesn't seem to work."

That's it — ad/tracker requests matching your enabled lists are now blocked at the proxy.

### HTTPS for the web UI

The web UI and API speak plain HTTP by default, so on a LAN the login and session cookie cross the
network in clear text. Two ways to fix that:

1. **Built in (Settings > HTTPS).** Pick *Issued by the Argus CA* (a certificate for the names you
   list, valid 397 days, renewed automatically 30 days before expiry) or *Uploaded certificate*
   (paste your own chain and key, e.g. from Let's Encrypt). It applies live on the same port: TLS
   and plain HTTP are told apart on the first byte, optionally redirecting HTTP to HTTPS (the CA
   download stays on plain HTTP). Browsers must trust the Argus CA first (download it from the
   Account page or `/api/v1/ca.crt`), otherwise they show a warning. Session cookies get `Secure`
   automatically. Uploaded keys are stored under `<data_dir>/webui-tls/` (mode 0600) and never
   shown again.
2. **Behind a reverse proxy** (Caddy, nginx, ...) that terminates TLS: see
   [docs/REVERSE-PROXY.md](docs/REVERSE-PROXY.md).

## Configuration

Edit `config/default.toml`:

```toml
[proxy]
host = "0.0.0.0"
port = 8080
enable_http2 = true
enable_websockets = true  # Requires building with --features websockets
# Who may use the proxy (CIDRs; others are closed at accept). Default: loopback, RFC 1918,
# CGNAT, link-local and ULA sources. An empty list allows nobody; use ["0.0.0.0/0", "::/0"] to
# open it to everyone (not recommended).
allowed_clients = ["127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "fc00::/7", "fe80::/10"]
# Destinations the proxy refuses to connect to (403, `x-adblock: destination-refused`): loopback,
# link-local/cloud metadata, multicast and the proxy's own listeners, always. Private ranges
# (RFC 1918, ULA, CGNAT) are allowed unless this is set:
block_private_destinations = false
# CIDR exceptions that win over the refusals above (never over the proxy's own listeners):
allowed_destinations = []
# How a blocked request is answered: "fail" (scripts, fetch/XHR, styles, pings, media, fonts and
# WebSockets fail like a network error; documents, frames and images keep their block page, blank
# page and 1x1 GIF) or "synthetic" (every block gets a well-formed success response). Also in
# Settings, applied live.
block_response = "fail"

[performance]
max_connections = 0          # 0 = derive from the soft RLIMIT_NOFILE (3 fds per connection plus a reserve; the soft limit is raised to the hard limit first)
connection_rate_limit = 10000  # new connections per second; a missing key means 10000, 0 = unlimited
rewrite_max_body_mib = 10    # largest response body (1-64 MiB) the body rules and content-dependent HTML removals buffer; larger ones pass through untouched. Applied live
rewrite_memory_mib = 256     # memory (32-4096 MiB) all responses being rewritten may hold at once; when spent, a response passes through untouched, nothing waits. Applied live

[mitm]
enabled = true
ca_cert_path = "certs/root-ca.crt"
ca_key_path = "certs/root-ca.key"
cert_cache_size = 1000

[adblock]
enabled = true            # Network/cosmetic blocking via the bundled filter engine
data_dir = "data/filters" # Database, cached list files and the compiled engine live here (see Storage layout)
auto_update = true
update_interval_hours = 24
# Control-plane downloads (lists, `!#include`, scriptlet resources) refuse private, loopback and
# link-local destinations by default; allow LAN hosts here (CIDRs, IPs or host names).
allowed_fetch_destinations = []   # e.g. ["192.168.1.0/24", "nas.lan"]
build_threads = 0               # list-build pool threads (parse/compile on a rebuild, low priority); 0 = half the cores
recent_blocked_keep_query = false # strip query strings from the recent-blocked list (they can hold tokens)
request_log_capacity = 1000 # request-log entries per ring (100 to 500000, about 1 KB each); live in Settings
respect_no_transform = false # true: skip body rewriting when the origin sends Cache-Control: no-transform

[userscripts]
enabled = true

[webui]
enabled = true
host = "0.0.0.0"
port = 3000                # Web UI + API
# Binding beyond loopback serves plain HTTP: turn on HTTPS in Settings (below) or put a
# TLS-terminating reverse proxy in front.
cookie_secure = "auto"     # "auto" | "always" | "never": Secure flag on session cookies; auto = when
                           # the request came over HTTPS through a proxy listed in trusted_proxies
trusted_proxies = []       # proxy IPs whose X-Forwarded-For / X-Forwarded-Proto are believed
# Accounts are created by registering in the Web UI; the first user becomes admin.
```

## Blocklist formats and lists

Each list has a **format** (`auto` by default: detected from the content) and an optional
**allowlist** flag (every rule of the list becomes an exception). The list's build report
(`GET /api/v1/lists/{id}/report`, shown on the **Filters** page) says which format was detected and
how many rules were network / cosmetic / handed off / skipped / deduplicated, with the first parse
issues. Pure domain rules (`||host^`, hosts and domain entries) are held in a compact domain set
instead of the engine.

### Supported blocklist formats

| Format | Example line | Maps to | Skipped or handed off |
|---|---|---|---|
| `abp` (Adblock Plus / EasyList) | `\|\|ads.example^$third-party` | engine network and cosmetic rules | options adblock-rust lacks are handed off (see below) |
| `ubo` (uBlock Origin) | `example.com##+js(aeld, click)` | as `abp`, plus scriptlets, `!#include`, `!#if` | as `abp` |
| `adguard` | `\|\|ads.example^$removeparam=id` | as `abp`; AdGuard-only syntax translated where possible | `#%#` JS, `$$` HTML filters, `$denyallow`, `$replace`, ... are handed off |
| `hosts` | `0.0.0.0 ads.example` | blocks the host and its subdomains | `localhost` and local names skipped |
| `domains` | `ads.example` (`*.d`, `.d` also accepted) | blocks the domain and subdomains | local names skipped |
| `dnsmasq` | `address=/ads.example/0.0.0.0` | blocks the domain | other directives skipped |
| `unbound` | `local-zone: "ads.example." always_nxdomain` | blocks the domain | non-blocking zone types skipped |
| `rpz` | `ads.example CNAME .` | blocks the domain; `rpz-passthru` becomes an exception | non-reject policies and custom answers skipped |
| `pihole` | `^ads[0-9]+\.example$` (regex) or `ads.example` | domains and host regex rules | unsupported regex anchors are errors |
| `adguard-home` | `\|\|ads.example^$important` | DNS-style `\|\|host^` rules and exceptions | unsupported modifiers skipped |
| `little-snitch` | `.lsrules` JSON | deny rules for hosts and domains | allow rules, non-host targets skipped |
| `surge` | `DOMAIN-SUFFIX,ads.example,REJECT` | domain, keyword, regex and CIDR rules | non-reject policies skipped |
| `clash` | `payload:` YAML with `+.ads.example` | domain, keyword, regex and CIDR rules | unsupported rule types skipped |
| `ip-list` | `192.0.2.0/24` | IP/CIDR/range block list checked for IP-literal hosts | none |

**Handed off** rules (`$replace`, `$jsonprune`, `$cookie`, `$removeheader`, HTML filters, `#%#`
JavaScript, ...) are parsed and kept, but not enforced yet. `GET /api/v1/rules/ext` lists them (kind,
raw rule, domains) and `GET /api/v1/engine/build` counts them per kind. A rule the engine cannot
parse is *rejected* and appears in the list's issues. `POST /api/v1/rules/validate` runs the same
conversion for a given format and reports each line as translated, accepted, handed off, skipped or
rejected without storing anything.

### List catalogue

All lists come from the signed argus-lists catalogue (EasyList, uBlock filters, AdGuard, HaGeZi,
OISD, Phishing Army, ...); none are compiled into the binary. A signed snapshot ships with it and is
used until a cached or fetched release verifies. A fresh install gets the catalogue's recommended
lists once, enabled; every other list is added on demand (Filters, then Catalogue, or
`POST /api/v1/lists/catalogue/{id}`). Any list can be enabled, disabled or removed, and a removed
list is never added back. Each entry shows its licence: check it before use.

The embedded snapshot lives in `crates/list-service/assets/catalogue/`; refresh it from the latest
release with `scripts/update-catalogue-snapshot.sh` before cutting a release.

### Fetch policy

Lists, `!#include` targets and the scriptlet resource URL are fetched by the control plane under a
stricter destination policy than proxied traffic: only `http`/`https`, and loopback, link-local
(cloud metadata), multicast, unspecified and private ranges (RFC 1918, ULA, CGNAT) are refused,
judged on the address actually connected to (so a name resolving internally is refused, and IPv6
literals and mapped forms are covered). Redirects are followed for at most 3 hops, never from
`https` to `http`, every hop is vetted the same way, and includes must stay on the list's origin.
URLs are checked when saved (`400`, code `fetch_destination_not_allowed` or `invalid_fetch_url`)
and again on every fetch. Hosting lists on your LAN: add its CIDR, IP or host name to
`adblock.allowed_fetch_destinations`. gzip, deflate, br and zstd replies are accepted and decoded as
a stream: `max_list_bytes` is enforced on the *decoded* bytes (all includes of a list share that
budget) and a compression-ratio cap (100:1 beyond the first MiB) stops decompression bombs; other
codings are refused. Lines echoed in build reports are cut to 80 characters.

### Build failures and limits

A failed build (for example a list set that exceeds adblock-rust's flatbuffer limits, roughly a
million non-domain rules; pure domain rules are not counted because they bypass the engine) leaves
the previous engine serving. The failure is logged, shown as `Failed` in the build state
(`GET /api/v1/engine/build`, Filters page) and the next successful build clears it. The limit is
not worked around by sharding: reduce the number of path-style rules, or prefer domain-format lists.

### Storage layout

Everything lives under `adblock.data_dir` (default `data/filters`):

- `argus.redb`: one database for list metadata, build reports, users, sessions, tokens, audit
  log and userscripts.
- `lists/`: raw list contents as content-addressed files (`lists/<sha256>`), garbage-collected when
  unreferenced.
- `engine.bin`: the compiled engine, domain set and handed-off rules, so a restart serves the last
  build before touching the network (invalidated when lists or the converter change).

Old sled directories are ignored (and can be deleted). `userscripts.data_dir` and
`webui.session_storage_path` no longer exist; the proxy refuses to start if they are still set.

### `bundled-ubo-resources` feature

Scriptlet rules (`##+js(...)`) need the uBlock Origin resource library. The default build embeds a
pinned copy of it (GPL-3.0; see `docs/LICENSING.md`). At runtime the freshest fetched copy wins,
then the on-disk cache `<data_dir>/resources.json`, then the embedded copy. To build without it:
`cargo build --release --no-default-features --features websockets` (the `full` feature includes it).

## Rule support

Rules the network engine cannot express are handed to the extended-rule index (`crates/ext-rules`),
built in the same off-thread compile step as the engine, persisted with it (same cache key) and
swapped in together with it, so a request never pairs one build's engine with another build's
extended rules. *Enforced* means it changes traffic on the HTTP/1.1 and HTTP/2 forward path
(plain and MITM); WebSocket handshakes see the network engine, the extended blocks (`top=`, `requestheader=` on the handshake's own headers, and the like) and the `$ipaddress` / `$network` checks; `$redirect`, `$removeparam`, `$urltransform`, `$cookie` and `$removeheader` do not apply to them (there is no resource to serve or request to rewrite)
(Argus never speaks HTTP/3 upstream and strips `Alt-Svc`, so there is no QUIC path).

Every row below also applies from a profile's own rules (a non-default profile's "Rules"), as it does from a list: the own layer is judged with the profile's lists, overrides them where they disagree (an own `@@` exception beats a list rule even when it is `$important`, a list's exception never cancels an own rule, an own `$badfilter` switches off the list rule it names), and merges with them where both act (see `docs/PROFILES.md`).

| Modifier / syntax | Status | Needs a trusted list |
| --- | --- | --- |
| Network rules, `@@`, `$important`, `$badfilter`, `$redirect`, `$removeparam`, `$generichide`, cosmetic `##` | enforced (engine) | no |
| `$replace` (text bodies up to the body cap, 10 MiB by default; on HTML it runs first, see below) | enforced | yes |
| `$jsonprune`, `$xmlprune` (up to 1 000 000 elements), `$hls` (all up to the body cap) | enforced | no |
| `$removeheader` (response and `request:`; forbidden list refused) | enforced | no |
| `$cookie` (removal on requests; removal and attribute edits on `Set-Cookie`) | enforced | no |
| `$permissions` (documents) | enforced | no |
| `$csp=` (documents and frames) | enforced: one more `Content-Security-Policy` header per policy, after the site's own. With `$doc` / `$frame` (or `$subdocument`) a rule or exception covers only that kind; with `1p`/`3p`, `domain`, `to`, `denyallow`, `method`. `@@...$csp` cancels every policy, `@@...$csp=value` only that one, `$important` outlives a plain exception, `@@...$document` and `$urlblock` cancel them all. Argus adds its own nonce to each policy, so `$csp=script-src 'none'` stops the page's scripts but not Argus's scriptlets (two nonces: scripts and styles; the one on Argus's persistent `<style>` admits styles only, and its script tags drop theirs once they have run, so a script a policy lets run cannot reuse them). `report-uri` / `report-to` values are refused. See "Response-header modifiers" below | no |
| `$inline-script`, `$inline-font` (uBO) | enforced: adds `script-src 'unsafe-eval' * blob: data:` / `font-src *` to the document; judged on the frame itself (as uBO does), `@@...$inline-script` cancels it | no |
| `$referrerpolicy=` (AdGuard CoreLibs only) | enforced on documents and frames: every `Referrer-Policy` header becomes the one value, and a `<meta name="referrer">` gets it too. If several rules match, the first `$important` one wins, else the first in list order (AdGuard applies one and does not say which; kept as a documented choice). `@@...$referrerpolicy` cancels all, `=value` that one. From an untrusted list only values no looser than the browser default are honoured (`no-referrer`, `same-origin`, `strict-origin`, `strict-origin-when-cross-origin`), and they never replace a site policy (header or meta) that leaks less: the stricter of the two stands. `origin`, `origin-when-cross-origin`, `no-referrer-when-downgrade` and `unsafe-url` need a trusted list ("Needs Trusted"), which replaces the site's policy. See `docs/PROFILES.md` for what a `no-referrer` page does to page attribution | no |
| `$urltransform` (same origin, path and query only, fetched transparently) | enforced | yes |
| `$method`, `$to`, `$denyallow` | enforced | no |
| `$redirect` / `$redirect-rule` the engine cannot hold (with `to`, `method`, `denyallow`, strict party): the named neutered resource is served; highest `:priority` wins; `@@` exceptions honoured | enforced | no |
| `$urlskip` (top-level navigations only, 307 straight to the extracted `http(s)` URL; chains of at most 8 hops; none where Argus is off for the site or an `@@...$document` exception applies; needs Fetch Metadata, which every current browser sends) | enforced | yes |
| `$ipaddress` (the address the connection really uses, before any byte is sent, pooled connections and WebSocket handshakes included; `lan`, `loopback`, prefixes, regex) | enforced; not judged, and shown as not enforced, while an upstream proxy is set | no |
| `$cname` rules and `@@...$cname` exceptions (the canonical name the dial already resolved, no extra lookup; while CNAME uncloaking is on) | enforced | no |
| `$generichide` combined with other options, `$specifichide`, `$elemhide` | enforced (`$generichide` + `$specifichide` hides nothing, as `$elemhide`; none of them switches HTML filtering `##^` off, only `$content` does, as in AdGuard; uBlock Origin agrees: its `elemhide` is `specifichide` plus `generichide`, which only gate its CSS cosmetic filtering) | no |
| `$urlblock` / `$content` / `$document` (page-level exceptions, `@@...`) | enforced as AdGuard's KB says. On a page an `@@...$urlblock` or `@@...$document` exception covers, the requests that page makes (scripts, images, XHR, frames, WebSockets) are not blocked, redirected, `$removeparam`-cleaned or `$urltransform`-ed, `$important` rules included, and neither is a `$header` response block, `$ipaddress`, `$cname` or a pop-up; `$cookie`, `$removeheader`, `$permissions` and `$csp` rules are off too. `@@...$content` and `@@...$document` switch off `$replace`, `$jsonprune`, `$hls` and HTML filters of the page's own response and of the requests it makes. `$network` rules judge the connection's endpoint alone and stay. The exception may be in a list (the engine-held `@@...$document` too, as in uBlock Origin and AdGuard), the custom rules or a profile's own rules: a list's exception lifts the lists' rules only, a profile's own lifts the lists' and its own. The page is the one the request names (`Referer`, else `Origin`; a request that names none lifts nothing) and the tab's top page. A cross-origin `Referer` carries only the origin: then an exception covers it only if it covers the whole host (`@@\|\|x^$document`), or the proxy saw which page the origin shows (so `@@\|https://x/\|$document` covers just the front page). The proxy cannot tell the tabs of a browser apart, so a frame origin framed by several pages (up to four; one lapses 10 minutes after the last frame load that named it) is judged under each of them: a block applies if it would in any of those tabs, and an exception lifts only when every one of them is covered (an origin with two different pages open has no known page, so a front-page-only exception covers nothing). The per-site switches (`no-popups`, `no-large-media`, ...) and the script policy are your own settings and are not lifted. The log shows the request as one allowed row that names the exception. See `docs/PROFILES.md` | no |
| `$genericblock` (AdGuard; uBO does not know it) | enforced: on a page an `@@...$genericblock` exception covers, rules with no permitted `$domain=` (a `~domain`-only rule counts as generic) do not block; `$redirect`, `$csp`, `$removeparam`, `$header`, `$popup` and `@@` rules keep applying, and so do `$important` rules unless the exception is `$important` too, as in AdGuard. A frame's requests are judged by the page that framed it when the proxy saw that navigation (AdGuard uses the tab's top frame); a frame site framed by several pages (the proxy cannot tell tabs apart) has its generic rules switched off only when every one of those pages has the exception. The exception may come from a list, the custom rules or a profile's own rules. See `docs/PROFILES.md` | no |
| `$header` (blocks a response whose header matches) | enforced. In uBlock Origin lists the value is a case-insensitive substring with `*` / `?` globs, `/re/` or `/re/i`, `~` to negate (absent header: only a negated condition holds); in AdGuard lists the whole value, as its KB says (see "Request context" below) | no |
| `top=` (uBO: the hostname of the tab's top page; `\|` lists, `~`, `entity.*`, `/regex/`) | enforced: a navigation is its own top page, a request of the top document is judged by its `Referer`, a frame's requests by the page that framed it when the proxy saw that navigation; no known top (never the frame's own page in its place) reads as uBO's empty `$topHostname` (positive entries miss, `~` entries of a blocking rule match, an exception does not apply); a frame site framed by several pages is judged once under each (the proxy cannot tell tabs apart): a blocking `top=` rule applies if any of them satisfies it (so `top=~T` blocks in a frame shared by T's tab and another), an exception only lifts the tops it covers; a WebSocket handshake's page is its `Origin`. Applied from a profile's own rules too | no |
| `requestheader=` (uBO; same value forms as `$header`) | enforced before the request is sent upstream, on the headers the browser sent (a WebSocket handshake's too); request headers are collected only while such a rule exists. Applied from a profile's own rules too | no |
| `$network` (AdGuard: `IP`, `IP:port`, `[v6]:port`, `/regex/` on `IP:port`; `@@` is "bypass data") | enforced on the connection's real address: a block drops the connection (explicit CONNECT and SOCKS, transparent, plain HTTP and the upstream connect of every decrypted request, WebSocket handshakes included); `@@` tunnels the endpoint without decryption (plain HTTP to it is forwarded unfiltered). Not judged, and shown as not enforced, while an upstream proxy is set. Applied from a profile's own rules too | `@@` exceptions only: they switch filtering off for the endpoint, so an untrusted list's is dropped (blocks are fine from any list) |
| HTML filters `##^` and `$$`: `:has-text` / `:contains`, `tag-content`, `wildcard`, `min-length` / `max-length` on a stream; `:has()`, `:is()`, `:upward()` / `:nth-ancestor()`, `:if()`, `:if-not()`, `:not()` with operators, `:min-text-length()`, `:xpath()`, `:content()`, selectors after an operator, `parent-elements` / `parent-search-level` on the parsed document (see [HTML filters](#html-filters)) | enforced | no |
| `[$url=pattern]` page scope of cosmetic rules and scriptlets (AdGuard; a basic-rule pattern or `/regex/` against the document's whole URL, alone or with `$domain` / `$path`) | enforced | no |
| `$app=`, `[$app=]` (AdGuard; the process that sent the request) | a list of applications: shown as not enforced, the rule is inert (a proxy cannot see the process); a list of `~` exclusions applies as if `$app` were absent | n/a |
| `@@...$extension` (AdGuard; switches off all userscripts, or the named ones, `~"name"` all but those) | enforced for Argus userscripts, by their `@name` (a `$document` exception does not reach userscripts) | no |
| My rules: uBlock Origin's dynamic filtering (`src des type action`: types `*`, `image`, `3p`, `inline-script`, `1p-script`, `3p-script`, `3p-frame`; `block`, `allow`, `noop`) and URL rules (`src url type action`) | enforced per profile, ahead of every list: `block` blocks whatever a list says (an exception does not help), `allow` lifts a block (`$important` too), `noop` leaves it to the lists. A narrower hit stops the walk, `noop` included; party is by registrable domain; a request with no page is judged under `behind-the-scene`; top-level documents are not judged; `inline-script` block adds a `script-src` policy that forbids inline code. Edits made in the extension's popup apply at once (the session) and become permanent with its padlock; the dashboard (Filters > Site switches) edits both layers and imports and exports uBO's My rules text. See `docs/PROFILES.md` | no |
| `#%#` JavaScript | enforced (runs before page scripts, after the boot runtime) | yes |
| AdGuard scriptlets (all 101 documented, with every alias; AdGuard Scriptlets 2.6.0 bundled) | enforced: the ones uBO also has run uBO's code unless a rule's arguments are ones only AdGuard's code reads as documented, the rest AdGuard's own (`+js(ag:<name>)`); `trusted-*` need a trusted list | yes |
| ABP snippets (`#$#`) | enforced for the ten names AdGuard implements (`abort-current-inline-script`, `abort-on-property-read`/`-write`, `abort-on-stack-trace`, `json-prune`, `log`, `prevent-listener`, `cookie-remover`, `strip-fetch-query-parameter`, `override-property-read`), one scriptlet per `;`-separated call, no trust needed; any other name is unsupported (neither uBO nor AdGuard has it), `log-addEventListener` still runs from a trusted list | yes |
| Extended CSS the engine rejected (`#?#`, `#$?#`) | partial: in-page evaluator (`:has-text`, `:matches-css*`, `:matches-attr`, `:matches-path`, `:min-text-length`, `:upward`, `:xpath`) | no |
| `$popup` | parsed only (no opener information in request headers) | n/a |
| `@@...$stealth[=options]` | enforced: turns the listed Stealth Mode options off for the page (see Stealth Mode below) | yes |
| other unknown options | parsed only, listed as `unsupported` in `GET /rules/ext` | n/a |

**Request context (`top=`, `requestheader=`, `$network`).** Sources checked: uBlock Origin
`static-net-filtering.js` (`FilterTopDomain*` read `$topHostname = fctxt.getTabHostname()`;
`FilterOnHeaders` / `FilterOnRequestHeaders`; `matchHeaders` orders a header block, then a
`HEADERS|ALLOW` or plain `ALLOW` exception, then `HEADERS|BLOCKIMPORTANT`), `static-filtering-parser.js`
(`parseHeaderValue`) and uBlock-issues #3151; AdGuard KB "$header" and "$network". uBO reads the
`$header` / `requestheader` value as a case-insensitive unanchored substring in which `*` is `.*` and
`?` is `.?` (an escaped one is literal text), `/re/` or `/re/i` as a regex, a leading `~` negates;
the AdGuard KB compares a string whole and documents neither a glob nor a negation, so rules from
AdGuard lists keep that reading. Argus differs from uBO in three ways, all on the safe side: uBO
captures request headers after the request has gone out and blocks the response, Argus judges them
before it is sent; uBO looks a header up in the response headers and then the request headers for
both options, Argus uses the response's for `$header` and the request's for `requestheader`; uBO
tests only the first header of a name, Argus any of them (a `~` condition holds when none matches).
In uBO lists an `@@...$header=` or `@@...$requestheader=` exception is judged on its own
condition (`FilterOnHeaders` in the allow realm, run by `matchHeaders` on the same headers as the
blocks): it cancels any header block of the matching URLs when the response (`$header`) or request
(`$requestheader`) carries what it asks for, whatever the block's value; a `$header` exception also
cancels `requestheader` blocks, judged on the request's headers, because the response does not
exist yet. In AdGuard lists an exception cancels the rule with the same value text. Exceptions that
carry an extended option and no value (`@@||host^$script,method=get`) cancel both kinds. An
`$important` block beats a non-`$important` exception. A plain `@@||host^` is held by the network
engine, which reports an exception only against a block of its own, so it cancels an extended block
(`$header`, `requestheader` and the other extended blocks alike) only for a request the engine blocks
too.
The value glob is translated as uBO's `parseHeaderValue` does: the text is split at `*` / `?` not
preceded by a backslash, and each part is escaped with `escapeForRegex`, backslash included, so `\*`
is a backslash and a star.
A `$network` rule names an address and, optionally, a port (the port must be equal: `:3478` does not
cover `:34788`); the regex is searched in `IP:port` (an IPv6 address in brackets). A matching
exception beats a block unless the block is `$important` and the exception is not. `$network` never
matches a host name; rules that name one are invalid. An `@@` exception turns decryption and filtering
off for the endpoint, so only a trusted list (or the user's own rules) may carry one. The tunnel is
judged on the address it dials: Argus resolves the name once more at the tunnel, judges that address,
and connects to exactly it; when the exception no longer covers it (the name resolves differently
than at the CONNECT) the connection is refused, never tunnelled unfiltered. A plain HTTP request
resolves its host once, judges that address, and is sent to it.

**Response-header modifiers.** Sources: uBlock Origin's Static filter syntax wiki ("csp",
"inline-script", "inline-font") and its `traffic.js` (`injectCSP`) and `static-net-filtering.js`
(`matchAndFetchModifiers`: exceptions are paired by value, an empty one is "except-all" and does
not apply to `$important` policies; `cspNoInlineScript` / `cspNoInlineFont` in `background.js`);
AdGuard's Knowledge Base ("$csp", "$referrerpolicy") and `tsurlfilter`'s `MatchingResult`
(`getCspRules`). Where the two differ: a plain `@@$csp` does not cancel an `$important` policy (uBO;
AdGuard's value-less exception cancels everything, even `$important`), while an `$important`
exception does cancel an `$important` policy (AdGuard, as for every other modifier in Argus; uBO keeps
an `$important` policy against any exception of its value). A document-level exception
(`@@...$document`, `@@...$urlblock`) cancels every policy, `$important` ones too, whichever index
holds it (AdGuard KB: it "disables all the `$csp` rules"; uBO's document exception turns filtering off
for the page), and the same for `$referrerpolicy`. `$removeheader=referrer-policy` is refused (AdGuard's forbidden list), so no other rule edits that
header and cancelling a `$referrerpolicy` rule never drops an unrelated edit. A typeless `@@||x^$urlblock` matches documents and frames of x only (tsurlfilter's `NetworkRule.loadOption` gives `$urlblock` the document and subdocument request types alone), so as a request exception it lifts a `||x^$document` block of x's own page; as a page exception it lifts the blocks, redirects, `$removeparam` and `$urltransform` rules of every request x's pages make (AdGuard KB: "disables blocking of all requests sent from the pages matching the rule"; uBO: a document exception turns filtering off for the page), `$important` ones included, a list's exception reaching the lists' rules and a profile's own exception both layers'; a request type of its own adds to the two types for the request-level reading. A `$csp` rule may only meet `doc`,
`frame`, `subdocument` or `all` among the request types; another type is refused, as uBO refuses it.
The policies are added whenever Argus is on for the site; a page Argus is switched off for gets none.

**What a script the policy admits can learn of Argus's nonces.** Argus's own script tags are in the page before any page script runs and drop their nonce once used, so none of it is readable afterwards. Where Argus adds a script later (the panel, `document-end` / `document-idle` userscripts, `GM_addElement`, friendly frames), the tag carries the script nonce from its creation to the end of the insertion; a friendly frame's tag is made, filled and appended with the parent's own saved natives, so a page that patched the frame's prototypes through `window[0]` sees none of it. The one way left to read it in that window is a synchronous mutation event (`DOMNodeInserted`) on a browser that still delivers them: Chromium has none since 127, and Firefox 160 delivers none (not with `dom.mutation_events.enabled` either; tested). On an older Firefox that does, a page script that registered the listener before Argus's late insertion can read `e.target.nonce` and run inline script under a nonce-only policy; the nonce is per response, and the tags that can be seen this way are the ones listed. Friendly frames carry no nonce at all: the frame's script is inline and the page's policy admits it by the `'sha256-...'` of its text (the proxy adds it wherever it adds the nonce, including the `no-scripting` policy and script-policy rules; the same text for every frame of a document, with each frame's own arguments in a `data-` attribute), so nothing a patched frame realm can read, patch or observe (`document.currentScript.nonce`, `Reflect.apply`, a `MutationObserver` on the frame) holds it. What the frame script runs is handed to the page's own boot once, by Argus's bundles right after it, and kept in the boot's closure; `rt.frame` takes only a real window that shows the document it is given, and the `contentWindow` / `contentDocument` getters installed into a frame realm call the page realm's own natives (a getter the page put there first is replaced, never wrapped). What a frame's boot does hold is the page token (it sends its class/id and unsupported-scriptlet reports with the frame realm's `fetch`, which a page may have patched): the token is bound to the host and reads only that host's panel state and reports classes for it. A page whose policy comes from a `<meta>` tag is not given the hash (a frame under it runs no Argus script, as before).

**Redirect rules split across the engines.** A `$redirect-rule` the network engine holds is asked
for when an extended rule blocks the request (the engine cannot see that block), and answers it with
the resource; an extended rule's own resource wins when both exist, and the blocking rule is the one
logged. A request blocked by `$ipaddress` after the connection is made is a plain block: as in uBlock
Origin, that check runs once the connection exists, too late to substitute a resource.

**Trust.** `$replace`, `$urltransform`, `#%#`, snippets and unknown scriptlets let a list author
rewrite content or run code in every page, so they are dropped (and counted per list in
`GET /api/v1/engine/build`, `ext_stats`) unless the list is *trusted*. Custom rules are always
trusted; downloaded lists are not until you turn on `trusted` (Filters page, or
`PUT /api/v1/lists/{id}` with `lists:write`; the change is audited). Exceptions never need trust.

**Precedence.** An engine block is final. An engine exception (`@@||host^`) does *not* switch off
extended rules: as in uBlock Origin and AdGuard, each modifier is disabled only by an exception
naming it (`@@||host^$replace`), with `$important` beating a plain exception; `$removeparam`
runs before `$urltransform`.

**Apply order for responses.** Header edits and `$header` blocking happen first; then, for a
document, `$replace` runs on the decoded text, and the HTML stages (content-dependent removals,
`##^`, cosmetic and script injection) see its result; non-HTML bodies go decode, transform
(`$replace`, `$jsonprune`, `$xmlprune`, `$hls`, in list order), re-encode. Bodies over a
body cap (`performance.rewrite_max_body_mib`, 10 MiB by default, in Settings and applied live), or
that arrive when the rewrite memory budget (`performance.rewrite_memory_mib`, 256 MiB by default, shared by every response being
rewritten; it never makes a response wait) is spent, pass through untouched, are counted
(`faults.rewrite_skips` in `GET /stats/proxy`: `over_cap`, `over_budget`) and are noted in the log. A body above 1 MiB is transformed off the connection's async worker. By default `Cache-Control: no-transform` is ignored (many CDNs send it on everything); with
`adblock.respect_no_transform = true` it skips all body work (header edits still apply). Documents are recognised from `Sec-Fetch-Dest`, else from
`Sec-Fetch-Mode: navigate`, `Upgrade-Insecure-Requests: 1` or an `Accept` listing `text/html`.

## AdGuard Filter Syntax

The filter engine supports AdGuard's advanced modifiers for fine-grained control over request/response handling:

### $removeparam - URL Parameter Removal

Remove tracking parameters from URLs:

```
# Remove specific parameter
||example.com^$removeparam=utm_source

# Remove multiple parameters (regex)
||example.com^$removeparam=/^(utm_source|utm_medium|utm_term)=/

# Remove all parameters
||tracking.site^$removeparam

# Case-insensitive regex
||example.com^$removeparam=/SESSION/i
```

### $removeheader - HTTP Header Removal

Remove unwanted HTTP headers:

```
# Remove response header (default)
||example.com^$removeheader=refresh

# Remove request header
||example.com^$removeheader=request:user-agent

# Security and framing headers cannot be removed
```

**Forbidden headers** follow AdGuard's published list (the CORS family `Access-Control-*`,
`Cross-Origin-*`, `Origin`, `Content-Security-Policy`, `X-Frame-Options`, `Referrer-Policy`,
`Sec-Fetch-*`, ...) plus the headers that frame the message (`Content-Length`, `Content-Type`,
`Content-Encoding`, `Transfer-Encoding`, `Connection`, `Host`, `Proxy-*`, ...); such a rule is
parsed but never applied. The full list is in `crates/ext-rules/src/headers.rs`.

### $replace - Content Replacement

Replace content in responses using regex:

```
# Basic replacement
||example.com^$replace=/test1/test2/

# Case-insensitive
||example.com^$replace=/ADS/removed/i

# Escape special characters
||example.com^$replace=/price\:\s*\$99/price: \$49/
```

**Limitations**:
- Only applies to text content types (HTML, JS, CSS, JSON)
- Maximum decoded response size: the body cap, 10 MiB by default (`performance.rewrite_max_body_mib`; larger bodies pass through untouched)
- Rules from trusted lists only (see below)

### Exception Rules

Disable modifiers for specific domains:

```
# Disable all removeparam rules for example.com
@@||example.com^$removeparam

# Disable specific removeheader rule
@@||example.com^$removeheader=refresh
```

## Stealth Mode: DPI and fingerprinting

Two options of Stealth Mode (Settings, Stealth Mode; off by default, applied live, each needs the master switch):

- **Protect from DPI** (`protect_dpi`, `$stealth=dpi`): the first bytes of a connection to a site (the TLS ClientHello of decrypted traffic and of tunnelled hosts, or the head of a plain HTTP request) leave in two TCP segments, cut inside the host name (SNI or `Host:`), so a network box that matches the name in the first packet misses it. It does not guarantee protection against every DPI system, and it is not used when Argus connects through an upstream proxy. Connections made this way are pooled apart from plain ones. Built into the vendored upstream client (see `docs/UPSTREAM-TLS.md`).
- **Block fingerprinting** (`block_fingerprinting`, `$stealth=fingerprinting`): pixel reads from a canvas (`getImageData`, `toDataURL`, `toBlob`, `OffscreenCanvas.convertToBlob`) and from WebGL (`readPixels`) get a tiny, stable change: about one pixel in eight has the lowest bit of one colour flipped. The change depends on the site (a keyed hash of its registrable domain, key random per process) so it is the same on every read until Argus restarts and different on each site. AdGuard's option covers canvas only; this also covers WebGL reads. Canvases drawn in web workers (other than `OffscreenCanvas.convertToBlob` in the page) and WebGPU are not covered; web apps that save a canvas may get a slightly different image. Done by the in-page script, so it needs HTML pages that Argus may add a script to.

`@@||example.org^$stealth=dpi` and `@@||example.org^$stealth=fingerprinting` (or a bare `@@...$stealth`) turn them off for a site.

## Cosmetic Filtering

Cosmetic filtering hides unwanted page elements and injects custom styles without blocking network requests.

### Element Hiding Rules (`##`)

Hide elements matching CSS selectors:

```
# Hide all elements with class .ad-banner
##.ad-banner

# Domain-specific hiding
example.com##.sidebar-ad

# Multiple domains
example.com,test.org##.promo-box

# Complex selectors
##div.ad-container > iframe[src*="ads"]
```

### Element Hiding Exceptions (`#@#`)

Disable hiding rules for specific domains:

```
# Allow .ad-banner on example.com
example.com#@#.ad-banner

# Domain negation - hide everywhere EXCEPT example.com
~example.com##.ad-banner
```

### Extended CSS Selectors (`#?#`)

Use advanced selectors not available in standard CSS:

```
# Hide elements containing specific text
example.com#?#div:contains(Advertisement)

# Case-insensitive text matching
example.com#?#div:contains(/sponsored/i)

# Hide parent elements using :has()
example.com#?#div:has(> .ad-label)

# XPath expressions
example.com#?#:xpath(//div[@class="banner"])

# Move up DOM tree
example.com#?#.ad-marker:nth-ancestor(2)

# Find ancestor matching selector
example.com#?#.inner:upward(div[data-ad])

# Remove elements entirely
example.com#?#.popup:remove()

# Match computed styles
example.com#?#div:matches-css(display: block)
```

### CSS Injection (`#$#`)

Inject custom CSS styles:

```
# Change element appearance
example.com#$#.container { background: transparent !important; }

# Hide with custom styles
example.com#$#.sticky-header { position: static !important; }

# Modify layout
example.com#$#.sidebar { width: 0 !important; }
```

**Security restriction**: Cannot use `url()` values to prevent resource loading.

### CSS Injection Exceptions (`#@$#`)

```
# Disable CSS injection on specific domain
example.com#@$#.container
```

### HTML filters

`##^selector` (uBlock Origin) and `$$` (AdGuard) remove elements from the HTML before the browser
sees it. A document is rewritten as a stream unless a matching rule needs more than that; then
the document is buffered, parsed the way a browser parses it, filtered, and written back.

- **Streamed**: a selector `lol_html` can run (type, class, id, attribute, `:not()`, `:nth-child()`,
  `>`, descendant), with `:has-text()` / `:contains()` / `:-abp-contains()`, `tag-content`,
  `wildcard`, `min-length`, `max-length` on `script` and `style`.
- **Parsed document** (uBO `html-filtering.js` `PSelector`): everything else. uBO's operators are
  `:has()`, `:has-text()`, `:if()`, `:if-not()`, `:min-text-length()`, `:not()`, `:nth-ancestor()` /
  `:upward()` (a number of levels, or a selector: the nearest ancestor), `:xpath()` (XPath 1.0; a `namespace::` axis or a namespace prefix is refused when the rule is
  loaded, never silently selecting nothing) and
  `:content()` (a `<template>`'s content), and the selector text that follows an operator
  (`html > body:not(.x):upward(1) > head > script:has-text(gtm)`) is evaluated from each node the
  operator gave. The CSS selector may use anything a browser does (`:has()`, `:is()`, sibling
  combinators, `:nth-*`). A plain `:has-text(text)` ignores case, as in uBO; `/regex/` does not
  unless it says `i`. uBO's cosmetic operators that its HTML filtering ignores (`:matches-css()`,
  `:matches-path()`, `:matches-attr()`, `:others()`, `:shadow()`, `:watch-attr()`, `:remove()`,
  `:style()`...) can never match there; Argus lists such a rule as `unsupported` with that reason.
  AdGuard's `$$` takes `tag-content`, `wildcard`, `min-length`, `max-length` (about the element's
  markup, 8192 by default once a content condition is given), `:contains()`, `[attr="v"]` (a
  substring test, `[attr]` tests presence) and, from AdGuard's own extension, `parent-elements`
  (the nearest listed ancestor within `parent-search-level`, default 3, is removed instead) .
- **Generic rules.** uBO rejects every generic `##^` filter (`html-filtering.js`: "Only exception
  filters are allowed to be global"). AdGuard's `$$` allows an empty domain list, and Argus enforces
  every such rule that the stream can decide from the element alone, on every site and without
  buffering a document: `$$tag[attr="v"]`, `$$script[tag-content="banner"]` (AdGuard's own example),
  `wildcard`, `min-length` and `max-length` on a `script` or `style`, and `:contains()` /
  `:has-text()` on any tag (the element's own text, up to the same size cap as with a site). A
  generic rule that needs ancestors, siblings or the whole document (`parent-elements`, `:upward()`,
  `:has()` or `:xpath()`, `tag-content` / `wildcard` / lengths on a tag other than `script` and
  `style`) would make Argus parse every page of every site, so it is listed `unsupported` with that
  reason and must name its sites.
- **Limits.** Only a document that a rule of the second kind matched is buffered, and the work is
  bounded so that no page can hurt the proxy (a panic or a stack overflow would end the process,
  so neither is caught: the code cannot reach them):
  at most 3 MiB decoded, in an ASCII-compatible encoding; at most 500 000 nodes and 512 levels of
  nesting (the parser is fed 4 KiB at a time and stopped as soon as the tree passes either);
  every loop over the document is metered, and one filtering gets 2 seconds and a fixed amount of
  work (an element's text is read from one string built once per document; `:has()`, descendant
  combinators, `~` and `:nth-*` are charged by the document's depth or fan-out before they run
  (`+` costs one neighbour and is not), and string comparisons in `:xpath()` read slices of that
  one string and are charged by length; `:xpath()` is an
  XPath 1.0 evaluator of our own, with no recursion on the document, whose expression is capped
  when the rule is compiled); at most three filterings run at once and the slot belongs to the
  job, so a client that disconnects frees nothing early; at most eight documents wait for a slot,
  for at most one second. When any bound is hit the document is passed through without those rules,
  a warning names the site and the reason, and the skip is counted: `dom_skipped_total`, and in
  the stats API `faults.html_filter_skips` by reason (`too_large`, `too_deep`, `timed_out`, `busy`,
  `encoding`, `failed`); the log summary names the host with the most skips. Memory is about 13
  times the document for a text-heavy page and 22 times for the densest markup (at most about
  65 MiB each, about 200 MiB for the three). Every other HTML document is rewritten as a stream,
  as before.

Sources: uBlock Origin `src/js/html-filtering.js` and `static-filtering-parser.js`
(`proceduralOperatorNames`, `normalizedOperators`); AdGuard Knowledge Base "HTML filtering rules"
and "Modifiers for non-basic type of rules" (`$url`, `$app`), "`$extension`"; AdGuard's browser
extension `ContentFilterRule` for `parent-elements`, `parent-search-level` and the 8192 default
(the Knowledge Base no longer documents the two ancestor attributes).

### Cosmetic Filtering Best Practices

1. **Use standard selectors when possible** (`##`) - better performance than extended CSS
2. **Be specific with domains** - reduces false positives
3. **Test exception rules** - verify they don't break website functionality
4. **Prefer element hiding over injection** - simpler and more maintainable
5. **Use `:remove()` carefully** - can break page functionality

## Scriptlet Injection

Scriptlets are JavaScript functions injected into pages to modify behavior that cannot be blocked with network or cosmetic filters.

### Basic Syntax

```
# AdGuard syntax
domain.com#%#//scriptlet('scriptlet-name', 'arg1', 'arg2')

# Exception rule
domain.com#@%#//scriptlet('scriptlet-name')
```

### Built-in Scriptlets

**abort-on-property-read** - Prevents access to object properties:
```
# Block access to window.advert property
example.com#%#//scriptlet('abort-on-property-read', 'advert')

# Throws ReferenceError when accessed
example.com#%#//scriptlet('abort-on-property-read', 'alert')
```

**abort-on-property-write** - Prevents writing to object properties:
```
# Prevent setting window.tracking
example.com#%#//scriptlet('abort-on-property-write', 'tracking')
```

**set-constant** - Override property values with constants:
```
# Set window.isAdBlocker to false
example.com#%#//scriptlet('set-constant', 'isAdBlocker', 'false')

# Set numeric value
example.com#%#//scriptlet('set-constant', 'adsShown', '5')

# Set to undefined
example.com#%#//scriptlet('set-constant', 'adConfig', 'undefined')
```

**remove-attr** - Remove HTML attributes from elements:
```
# Remove data-ad attribute from divs
example.com#%#//scriptlet('remove-attr', 'data-ad', 'div')

# Remove onclick from buttons
example.com#%#//scriptlet('remove-attr', 'onclick', 'button.ad-button')
```

**remove-class** - Remove CSS classes from elements:
```
# Remove 'premium-only' class
example.com#%#//scriptlet('remove-class', 'premium-only', 'div.content')

# Remove multiple classes
example.com#%#//scriptlet('remove-class', 'overlay', 'body')
```

**noopjs** - No-operation scriptlet (placeholder):
```
# Does nothing, useful for testing
example.com#%#//scriptlet('noopjs')
```

### Cross-Browser Compatibility

The implementation supports AdGuard and uBlock Origin syntax:

```
# AdGuard syntax
example.com#%#//scriptlet('abort-on-property-read', 'alert')

# uBlock Origin syntax (aliases supported)
example.com#%#//scriptlet('ubo-abort-on-property-read.js', 'alert')

# Adblock Plus syntax (aliases supported)
example.com#%#//scriptlet('abp-abort-on-property-read', 'alert')
```

### Argument Escaping

Use backslash to escape special characters in arguments:

```
# Escape quotes
example.com#%#//scriptlet('set-constant', 'message', 'it\'s working')

# Escape commas in arguments
example.com#%#//scriptlet('abort-on-property-read', 'config.ads\,trackers')
```

### Exception Rules

Disable scriptlets for specific domains:

```
# Disable all scriptlets
example.com#@%#//scriptlet()

# Disable specific scriptlet
example.com#@%#//scriptlet('abort-on-property-read')
```

### Scriptlet Execution

Scriptlets are:
- Injected before page scripts execute
- Wrapped in IIFE for isolation: `(function() { 'use strict'; /* scriptlet code */ })();`
- Execute in page context (not extension context)
- Can modify page behavior without network blocking

### Security Considerations

1. **Scriptlets execute in page context** - they have full access to the DOM
2. **Use trusted filter lists only** - malicious scriptlets can steal data
3. **Test before deploying** - ensure scriptlets don't break functionality
4. **Monitor for exceptions** - some sites detect and block scriptlet injection

## Auto-Update System

The filter engine includes an automatic update system for keeping filter lists current.

### Basic Usage

```rust
use filter_engine::{FilterEngine, UpdateConfig};

// Create engine
let engine = FilterEngine::new("./data".into())?;

// Enable auto-update with default config (24-hour updates)
engine.enable_auto_update(UpdateConfig::default());

// Start the background updater
engine.start_auto_update().await;
```

### Update Configuration

```rust
use filter_engine::UpdateConfig;

let config = UpdateConfig {
    interval_hours: 12,           // Update every 12 hours
    enabled: true,                // Auto-update enabled
    verify_checksums: true,       // Verify MD5 checksums
    max_retries: 3,               // Retry failed updates 3 times
    retry_delay_secs: 300,        // Wait 5 minutes between retries
};

engine.enable_auto_update(config);
engine.start_auto_update().await;
```

### Manual Updates

Trigger an immediate update manually:

```rust
// Trigger update and get results
let (updated, failed) = engine.trigger_update().await?;
println!("Updated: {}, Failed: {}", updated, failed);
```

### Update Statistics

Monitor update history and per-list statistics:

```rust
// Get update statistics
if let Some(stats) = engine.update_stats() {
    // Get recent update attempts
    let recent = stats.get_attempts(10);
    for attempt in recent {
        println!("Update at {}: {} updated, {} failed",
            attempt.timestamp, attempt.lists_updated, attempt.lists_failed);
    }

    // Get statistics for specific list
    if let Some(list_stats) = stats.get_list_stats("easylist") {
        println!("EasyList: {} successful, {} failed",
            list_stats.success_count, list_stats.failure_count);
        println!("Last checksum: {:?}", list_stats.last_checksum);
    }

    // Get all list statistics
    let all_stats = stats.get_all_list_stats();
    for stat in all_stats {
        println!("{}: success={}, failures={}",
            stat.list_id, stat.success_count, stat.failure_count);
    }
}
```

### Checksum Verification

Filter lists can include MD5 checksums for integrity verification:

```
! Title: EasyList
! Checksum: 8/FRX6I9PqnMzpPRCLwE5Q==
example.com##.ad-banner
```

The update system:
- Automatically extracts checksums from filter list headers
- Calculates MD5 hash of downloaded content (excluding checksum line)
- Compares checksums and rejects corrupted downloads
- Stores last verified checksum for each list

### Atomic Hot Reload

Updates are applied atomically without downtime:

1. **Download Phase**: All filter lists downloaded in parallel
2. **Verification Phase**: Checksums verified if enabled
3. **Compilation Phase**: New filter engine compiled
4. **Atomic Swap**: Old engine replaced via arc-swap
5. **No Downtime**: Requests continue during entire process

### Stopping Auto-Update

```rust
// Stop the background scheduler
engine.stop_auto_update();

// Check if running
if engine.is_auto_update_running() {
    println!("Auto-update is active");
}
```

### Updating Configuration

Change configuration without restarting:

```rust
let new_config = UpdateConfig {
    interval_hours: 6,  // Change to 6-hour updates
    ..engine.get_update_config().unwrap()
};

engine.set_update_config(new_config);
```

### Error Handling

The update system includes comprehensive error handling:

- **Network Errors**: Automatic retries with exponential backoff
- **Checksum Failures**: Lists rejected, errors logged
- **Partial Failures**: Successful lists still loaded
- **Statistics Tracking**: All failures recorded with error messages

```rust
match engine.trigger_update().await {
    Ok((updated, failed)) => {
        println!("Update completed: {} updated, {} failed", updated, failed);

        // Check for failures
        if failed > 0 {
            if let Some(stats) = engine.update_stats() {
                for stat in stats.get_all_list_stats() {
                    if let Some(error) = stat.last_error {
                        eprintln!("List {} failed: {}", stat.list_id, error);
                    }
                }
            }
        }
    }
    Err(e) => {
        eprintln!("Update failed completely: {}", e);
    }
}
```

### Best Practices

1. **Set appropriate intervals**: 12-24 hours for most filter lists
2. **Enable checksum verification**: Protects against corrupted downloads
3. **Monitor statistics**: Track update success rates
4. **Handle failures gracefully**: Don't fail application on update errors
5. **Use conditional requests**: ETags prevent unnecessary downloads (automatic)
6. **Test before production**: Verify update behavior in staging

### Implementation Details

- Uses `tokio::time::interval` for scheduling
- Background task runs in separate spawn
- Thread-safe with `Arc<RwLock<T>>` for shared state
- MD5 checksums follow AdBlock Plus standard
- Base64 encoding for checksum representation
- Supports ETag-based conditional requests

## Userscripts

Tampermonkey/Violentmonkey-style userscripts run in the page, injected by the proxy. They need no
browser extension: the proxy rewrites HTML responses and answers a small backend itself.

### How it works

1. A script is installed through the Web UI or the API in two steps (`plan`, then `confirm`). The
   plan lists the grants, `@connect` hosts, match scope (broad scopes such as `<all_urls>` and
   `@connect *` are flagged) and anything unsupported; nothing runs until you approve it.
2. For each HTML document the proxy asks the profile's script index which scripts match
   (`@match`/`@include`/`@exclude`/`@noframes`; top frame vs. iframe comes from `Sec-Fetch-Dest`).
   With no installed scripts, or no match, nothing is added to the page and no extra request is made.
3. Each matching script becomes one classic `<script src="/__adblock__/us/<doc>.<n>.js">` at the top
   of `<head>` (so `@run-at document-start` runs before page scripts; the runtime stages
   `document-body`/`-end`/`-idle`). A script with a syntax error cannot break another script.
   The bundle URL is per document, unguessable, single use and `no-store`; the page's CSP is
   adapted the same way as for the blocker's own scripts (nonce, `connect-src`, Trusted Types name).
4. The runtime talks to `/__adblock__/gm/v1/*` on the page's own origin. Every call needs a
   capability token (HMAC over profile, script, version, origin, grants and expiry), the matching
   `Origin`, same-origin fetch metadata and a custom header. Authority comes from the stored script:
   `@grant`, `@connect`, quotas and the destination policy are enforced server-side. Protocol:
   `docs/USERSCRIPT-PROTOCOL.md`.

Outbound `GM_xmlhttpRequest`/`GM_download` traffic goes through the proxy's own upstream client under
the same destination policy as proxied traffic (loopback, link-local, the proxy's own listeners and,
if configured, private ranges are refused even for `@connect *`), re-checks `@connect` on every
redirect, and streams both ways in bounded memory. It is not run through the filter engine (script
managers do not filter either). Cookies: the proxy cannot see the browser's cookie store, so
`GM_cookie` and non-anonymous requests use a per-profile jar inside the proxy (in memory, lost on
restart); the browser's own cookies are never attached to a script's request.

### What works

`GM_getValue/setValue/deleteValue/listValues` (+ `GM.*` promise forms, `GM_getValues`...),
`GM_addValueChangeListener` (also across tabs), `GM_addStyle`, `GM_addElement`,
`GM_getResourceText/URL`, `@require`, `GM_xmlhttpRequest` (GET/POST/headers, progress, abort,
timeout, redirects), `GM_download`, `GM_cookie`, `GM_info`, `unsafeWindow`, `GM_openInTab`,
`GM_setClipboard`, `GM_notification`, `GM_registerMenuCommand` (registry only), `@grant none`.
Install, update checks (manual or scheduled; an update that widens `@match`/`@grant`/`@connect`
stays pending until approved), per-script enable/disable, storage view/clear and JSON
export/import are in the Web UI and the API (`docs/API.md`).

### What cannot work through a proxy

- **No isolated world.** Scripts run in the page's JavaScript world. `@sandbox`, `@inject-into
  content` and `@run-in` cannot be honoured (reported at install). `@grant none` scripts and
  `unsafeWindow` are the page's `window`.
- No `@webRequest`/`GM_webRequest`, no `@run-at context-menu`, no toolbar/context-menu UI, no other
  extension-only APIs. Menu commands are collected but there is no panel yet, and with several
  scripts on one page only the first script's commands are registered.
- The proxy cannot write files (`GM_download` saves through the browser) or read the browser's cookies.
- `@unwrap` scripts need an inline script, so they do not run under CSPs or Trusted Types that
  forbid it. Pages sent with CSP `sandbox` (no `allow-scripts`) get no scripts at all.
- The browser must trust the proxy CA and reach the page through the proxy; HTTP/3 is not supported.

### Hostile pages (read this)

A userscript shares its world with the page, so a page is not fully contained. What the design
does: the runtime captures `fetch`, `JSON`, `Promise`, `Function.prototype.call/apply/bind`, DOM
prototypes and stream readers before any page code runs, keeps tokens only in closures (never in
the DOM, an attribute or a URL), serves each bundle once, and deletes its own `<script>` element. A
page that overrides `fetch`, `JSON.parse` or `Function.prototype.call` after load cannot read a
token or hijack a script's calls, and its own calls to the endpoints are refused (browser tests
assert this). What it can still do: poison built-ins before they are captured if it runs before
the proxy's script (not possible for an inline script in the document, but for an extension or an
earlier same-origin frame); tamper with objects it receives later, for example
observe the values a script reads through `Promise.prototype.then` or anything a script writes to
the DOM or exposes on `window`; and, with a token it somehow stole, act as that one script on that
one origin until the token expires (one hour), within that script's approved grants and `@connect`.
Only install scripts you trust with the data of the sites they run on.

**Service workers.** A service worker sees every same-origin request of its pages, so it can read
the `X-GM-Token` header of a script's backend calls and answer any request, including the boot
script and bundle URLs, with its own content. No header or token scheme can stop that: a worker's
`fetch` handler is always in the path. `userscripts.service_worker_policy` therefore acts on the
workers themselves: `block_when_privileged` (default) refuses service-worker script fetches
(registration fails with a 403) and unregisters existing workers, on hosts where a script with
`GM_xmlhttpRequest`, `GM_download` or `GM_cookie` may run; `block` does so for every host the
proxy serves userscripts on; `allow` leaves workers alone, and then they can read those tokens
and GM traffic. Residual exposure with the default: a worker that already controls a page keeps
doing so until the first load that unregisters it, and a worker on a host with only
non-privileged scripts can still see their calls. Bundle URLs are additionally refused unless
fetched by a `<script>` element, which stops a worker from fetching one itself with `fetch()`.

### Configuration

```toml
[userscripts]
enabled = true                 # inject scripts and serve the GM backend
update_check_interval_hours = 0  # scheduled update checks (0 = off)
auto_apply_updates = false     # apply only updates that do not widen grants/@match/@connect
service_worker_policy = "block_when_privileged"  # allow | block_when_privileged | block
```

Stored scripts from before the rewrite (`resources` map format) cannot be read; they are dropped
with a log line when the database is loaded.

## Browser extension

An optional extension shows the real upstream certificate Argus saw for the current site and flags invalid ones. Sign in from the extension with your Argus username and password; it creates its own token (`logs:read` and `userscripts:bridge`) and never stores the password. The **Browser extension** page in the web UI has the download, the steps and the Argus address, and lists the browsers you signed in from so you can sign them out.

- Download `argus-extension-<version>-chrome.zip` or `-firefox` from the [Releases](https://github.com/metril/argus/releases) page (checksums in `SHA256SUMS`).
- **Chrome/Chromium**: unzip, open `chrome://extensions`, enable Developer mode, "Load unpacked", select the folder.
- **Firefox**: install the signed `.xpi` if the release has one (Firefox 140 or newer). Otherwise load the zip temporarily from `about:debugging#/runtime/this-firefox` ("Load Temporary Add-on"); it is removed on restart.

## Per-device profiles

A profile is a set of enabled filter lists plus its own custom rules; devices are mapped to
profiles and everything else uses the built-in `default` profile. Explicit-proxy devices are
identified by a token sent as the proxy password, transparent-mode devices by source address
(tokens are the stronger identity). `proxy.require_device_token = true` makes explicit-proxy
connections without a known token fail with `407`. Statistics and the master on/off switch stay
global. Profiles and devices are compiled in the background whenever they change. Details, limits
and delete behaviour: [docs/PROFILES.md](docs/PROFILES.md).

## Script control

NoScript-style control of what a page may run and load, per site, enforced by the proxy. It is
**off until you switch it on** (`PUT /api/v1/policy/settings`, or the dashboard's "Script policy" page).
Full model, tables and limits: [docs/SCRIPT-POLICY.md](docs/SCRIPT-POLICY.md).

- **How it works.** A generated `Content-Security-Policy` is added to each HTML document as an extra
  header (browsers intersect it with the site's own, so it can only restrict). The proxy also rewrites
  the HTML where CSP cannot express the intent (`<noscript>` revealed, optional stripping of blocked
  `<script>` elements, meta refresh, `ping`), and refuses denied third-party subresources early when
  it knows which page asked. Our own injected resources keep working under any policy.
- **Presets.** `default` (first party everything; third-party scripts, plugins, workers and pings
  blocked), `trusted` (nothing added), `untrusted` (no scripts at all, `<noscript>` shown) and
  `custom`. Per-site rules, a per-page source matrix ("allow `cdn.example.net` on `example.com`") and
  temporary permissions (5 minutes, 1 hour, 1 day, until restart) are in the dashboard and API.
- **Userscripts** run regardless of page restrictions (as in every userscript manager); what a script
  creates (inline handlers, `eval`) still obeys the page policy.
- **The panel.** `PUT /api/v1/policy/panel {"enabled": true, "pin": "..."}`, then press
  **Alt+Shift+A** on any page (configurable). A read-only panel opens in a closed shadow root: preset,
  blocked sources by domain with per-capability toggles, temporary allows, per-site ad blocking,
  userscripts and their menu commands. It cannot change anything itself: **changes are confirmed on a
  page only the proxy answers** (`https://adblock.invalid/`), with your PIN, because a hostile page
  can do anything the panel can. Authentication is `pin` (default), `session` (use the dashboard) or
  `none` (trusted LAN only). In transparent mode that name does not resolve unless your DNS points it
  at the gateway; use the dashboard instead. Threat model and residual risks:
  [docs/SCRIPT-POLICY.md](docs/SCRIPT-POLICY.md#the-in-page-panel).
- **What CSP cannot do.** Deny carve-outs ("all third parties except `ads.net`") and per-URL allows
  cannot be written in CSP; `sendBeacon` cannot be separated from `connect`; service-worker and cached
  pages keep the policy they were stored with; only HTML documents get the header. See the list in
  [docs/SCRIPT-POLICY.md](docs/SCRIPT-POLICY.md#what-csp-cannot-express).
- **Config.** `[script_control]` in `config/default.toml`: `panel_enabled` (global switch),
  `panel_host` (must end in `.invalid`), `dashboard_url`.

## Security and Sandboxing (Week 16)

The userscript engine includes comprehensive security hardening to protect against malicious scripts and prevent security vulnerabilities.

### Security Policy

Configure security policies for userscript execution:

```rust
use userscript_engine::{SecurityPolicy, UserscriptRuntime};

// Default policy (recommended for production)
let policy = Arc::new(SecurityPolicy::default());

// Strict policy (maximum security)
let strict_policy = Arc::new(SecurityPolicy::strict());

// Permissive policy (development only)
let dev_policy = Arc::new(SecurityPolicy::permissive());

// Custom policy
let custom_policy = Arc::new(SecurityPolicy {
    max_execution_time_ms: 15_000,
    max_memory_bytes: 75 * 1024 * 1024,
    require_https: true,
    strict_csp: true,
    max_requires: 15,
    max_resources: 30,
    enable_audit_log: true,
    ..Default::default()
});

// Create runtime with security policy
let runtime = UserscriptRuntime::with_security(manager, storage, policy);
```

### Security Features

#### 1. URL Validation

All @require and @resource URLs are validated against the security policy:

```rust
// HTTPS enforcement
policy.require_https = true;  // Block HTTP URLs

// Domain allowlist
policy.allowed_domains.insert("cdn.jsdelivr.net".to_string());
policy.allowed_domains.insert("code.jquery.com".to_string());

// Domain blocklist
policy.blocked_domains.insert("malicious-site.com".to_string());

// Automatic blocking of private IPs
// localhost, 127.0.0.1, 10.x.x.x, 192.168.x.x, 172.16-31.x.x
```

#### 2. Source Code Validation

Scripts are scanned for dangerous patterns before execution:

```javascript
// Blocked patterns:
// - eval()
// - Function() constructor
// - setTimeout/setInterval with string arguments
```

```rust
let validator = ScriptValidator::new(policy.clone());

// Validate script source
validator.validate_source(&script.source)?;

// Validate metadata
validator.validate_requires(&script.metadata.requires)?;
validator.validate_resources(&script.metadata.resources)?;
validator.validate_grants(&script.metadata.grants)?;
```

#### 3. Permission Validation

GM_* API access is controlled by @grant declarations:

```javascript
// ==UserScript==
// @name         Secure Script
// @grant        GM_setValue
// @grant        GM_getValue
// ==/UserScript==

// ✓ Allowed (granted)
GM.setValue('key', 'value');

// ✗ Blocked (not granted)
GM.xmlhttpRequest({ url: "..." });  // Error: Missing @grant GM_xmlhttpRequest
```

```rust
// Check if API is allowed
policy.is_api_allowed("GM_setValue", &grants);

// Block dangerous APIs globally
policy.blocked_gm_apis.insert("unsafeWindow".to_string());
```

#### 4. Security Audit Logging

All security events are logged for monitoring:

```rust
// Get audit log
let auditor = runtime.auditor();

// Recent events
let recent = auditor.get_recent_entries(100);

// Events for specific script
let script_events = auditor.get_script_entries("my-script");

// Audit statistics
let stats = auditor.get_statistics();
println!("Total events: {}", stats.total_events);
println!("Permission denied: {}", stats.permission_denied);
println!("API calls: {}", stats.api_calls);
println!("Network requests: {}", stats.network_requests);
println!("Policy violations: {}", stats.policy_violations);
println!("Suspicious activity: {}", stats.suspicious_activity);

// Clear audit log
auditor.clear();
```

#### 5. Resource Limits

Enforce limits on script resources:

```rust
// Maximum @require dependencies
policy.max_requires = 20;

// Maximum @resource files
policy.max_resources = 50;

// Maximum execution time (milliseconds)
policy.max_execution_time_ms = 30_000;

// Maximum memory usage (bytes)
policy.max_memory_bytes = 100 * 1024 * 1024;
```

### Audit Events

The security auditor tracks these event types:

- `ExecutionStart` - Script execution started
- `ExecutionComplete` - Script executed successfully
- `ExecutionFailed` - Script execution failed
- `ApiCall` - GM_* API function called
- `NetworkRequest` - HTTP request made (@require/@resource)
- `PermissionDenied` - Permission check failed
- `ResourceLoaded` - External resource loaded
- `PolicyViolation` - Security policy violated
- `SuspiciousActivity` - Suspicious behavior detected

### Security Best Practices

1. **Use strict policy in production**:
   ```rust
   let policy = SecurityPolicy::strict();
   ```

2. **Enable HTTPS enforcement**:
   ```rust
   policy.require_https = true;
   ```

3. **Enable audit logging**:
   ```rust
   policy.enable_audit_log = true;
   ```

4. **Review audit logs regularly**:
   ```rust
   let stats = auditor.get_statistics();
   if stats.policy_violations > 0 {
       warn!("Policy violations detected!");
   }
   ```

5. **Validate scripts before installation**:
   ```rust
   let validator = ScriptValidator::new(policy);
   validator.validate_source(&source)?;
   ```

6. **Use domain allowlists**:
   ```rust
   // Only allow trusted CDNs
   policy.allowed_domains.insert("cdn.jsdelivr.net".to_string());
   policy.allowed_domains.insert("cdnjs.cloudflare.com".to_string());
   ```

### Security Example

Complete example with security hardening:

```rust
use userscript_engine::{
    UserscriptManager, UserscriptRuntime, UserscriptStorage,
    SecurityPolicy, RunAt, AuditEvent
};
use std::sync::Arc;

// Create strict security policy
let mut policy = SecurityPolicy::strict();
policy.allowed_domains.insert("cdn.jsdelivr.net".to_string());
policy.allowed_domains.insert("code.jquery.com".to_string());
policy.max_requires = 5;
policy.max_resources = 10;
let policy = Arc::new(policy);

// Create manager and storage
let manager = Arc::new(UserscriptManager::new("./data/userscripts".into())?);
let storage = Arc::new(UserscriptStorage::new("./data/storage".into())?);

// Create runtime with security
let runtime = UserscriptRuntime::with_security(
    manager.clone(),
    storage,
    policy.clone()
);

// Install script (with validation)
let script = r#"
// ==UserScript==
// @name         Secure Script
// @match        *://example.com/*
// @require      https://code.jquery.com/jquery-3.6.0.min.js
// @grant        GM_setValue
// @grant        GM_getValue
// ==/UserScript==

GM.setValue('last_visit', new Date().toString());
console.log('Last visit:', GM.getValue('last_visit', 'Never'));
"#;

manager.install(script.to_string())?;

// Execute with security validation
let results = runtime.execute_for_url(
    "https://example.com/page",
    RunAt::DocumentStart
).await?;

// Check audit log
let auditor = runtime.auditor();
let stats = auditor.get_statistics();
println!("Execution stats:");
println!("  API calls: {}", stats.api_calls);
println!("  Network requests: {}", stats.network_requests);
println!("  Policy violations: {}", stats.policy_violations);

// Review violations
if stats.policy_violations > 0 {
    for entry in auditor.get_recent_entries(10) {
        if matches!(entry.event, AuditEvent::PolicyViolation | AuditEvent::PermissionDenied) {
            eprintln!("Security event: {:?} - {}", entry.event, entry.details);
        }
    }
}
```

### Implementation Notes (Week 15)

- **Week 13**: Metadata parser, storage, basic GM_* APIs
- **Week 14**: Boa JavaScript engine integration, advanced GM_* APIs
- **Week 15**: Execution orchestration, @run-at timing, @require/@resource support
- UserscriptRuntime manages execution lifecycle
- Automatic @require and @resource fetching with caching
- DocumentReadyState determines when scripts execute
- ExecutionResults tracks success/failure
- PageContext for injected CSS management
- MIME type detection for resources
- Base64 data URL generation

### Implementation Notes (Week 16)

- **Week 13**: Metadata parser, storage, basic GM_* APIs
- **Week 14**: Boa JavaScript engine integration, advanced GM_* APIs
- **Week 15**: Execution orchestration, @run-at timing, @require/@resource support
- **Week 16**: Security hardening, sandboxing, audit logging
- SecurityPolicy for configurable security controls
- URL validation with HTTPS enforcement and domain filtering
- Source code validation (blocks eval, Function, etc.)
- Permission validation for GM_* APIs
- Security audit logging for all events
- Resource limits (@require, @resource, execution time, memory)
- Comprehensive test coverage (18 security tests)

### Limitations (Week 16)

These will be addressed in future phases:

- **Async GM_xmlhttpRequest**: Currently synchronous validation only
- **DOM Manipulation**: Scripts execute in Boa context (no real DOM yet)
- **Execution Time Limits**: Policy defined but not yet enforced at runtime
- **Memory Limits**: Policy defined but not yet enforced at runtime
- **System Integration**: Notifications and clipboard are logged/stored, not system-level

## Project Structure

```
argus/
├── Cargo.toml                      # Workspace manifest
├── crates/
│   ├── proxy-core/                 # Core proxy server
│   ├── filter-engine/              # Adblocking engine
│   ├── userscript-engine/          # Userscript execution
│   ├── web-api/                    # REST API backend
│   ├── web-ui/                     # Leptos frontend
│   └── common/                     # Shared utilities
├── config/                         # Configuration files
├── certs/                          # Generated certificates
├── data/                           # Filter lists and userscripts
├── logs/                           # Application logs
├── tests/                          # Integration tests
└── benches/                        # Performance benchmarks
```

## Development Roadmap

- **Phase 1 (Weeks 1-4)**: Core proxy with MITM
- **Phase 2 (Weeks 5-7)**: HTTP/3 and WebSocket
- **Phase 3 (Weeks 8-12)**: Adblocking engine
- **Phase 4 (Weeks 13-16)**: Userscript execution
- **Phase 5 (Weeks 17-21)**: WebUI and production features

**Total Timeline**: 21 weeks to v1.0.0 (updated with security hardening: 65-70 weeks)

See [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md) for detailed timeline.

## Legal & Compliance

**IMPORTANT**: This software performs TLS interception (MITM). You MUST:

1. Only use on networks you own/administer
2. Obtain informed consent from all affected users
3. Comply with applicable wiretapping laws (ECPA, CFAA in US)
4. Display privacy notices and user consent mechanisms
5. Not use for malicious purposes (unauthorized surveillance, data theft)

See `docs/LEGAL.md` for full compliance requirements.

## Contributing

Contributions are welcome! Please:

1. Read `CONTRIBUTING.md`
2. Open an issue for major changes
3. Follow Rust style guidelines (`cargo fmt`, `cargo clippy`)
4. Add tests for new features
5. Update documentation

## License

Proprietary. All rights reserved. Not licensed for redistribution.

## Security

Report security vulnerabilities to: security@example.com

See `docs/SECURITY.md` for our security policy.

## Acknowledgments

- [Brave's adblock-rust](https://github.com/brave/adblock-rust) - Core adblocking engine
- [Boa](https://github.com/boa-dev/boa) - JavaScript engine
- [Tokio](https://tokio.rs) - Async runtime
- [Hyper](https://hyper.rs) - HTTP implementation
- [tokio-tungstenite](https://github.com/snapview/tokio-tungstenite) - WebSocket implementation

## Status

**Current Version**: v0.3.0 (Alpha)

- ✅ **Phase 1 Complete**: HTTP/1.1, HTTP/2, MITM, Docker deployment
- ✅ **Phase 2 Complete**: WebSocket support (HTTP/3 server removed; `Alt-Svc` stripped instead)
- 🚧 **Phase 3 In Progress**: Adblocking engine (Core filter engine complete, Week 8/12)
- 📅 **Phase 4 Planned**: Userscript execution
- 📅 **Phase 5 Planned**: Web management UI
