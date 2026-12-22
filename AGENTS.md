# Durin: agent guide

Passkey gate for a family of hosts (Revet, C++23). A reverse proxy's forward auth asks Durin about every request to a gated host under one of its domains; one sign-in at the auth host covers every app. Named for the Doors of Durin. Proxy setup: `docs/proxies.md`.

## Build, run
- `./install.sh <host> <proxy>` does everything on a new machine; with no arguments it rebuilds and restarts. It prints the matching `## <Proxy>` section of `docs/proxies.md`, replacing `example.com`, `auth.example.com` and `3130`, so recipes keep those placeholders.
- By hand: `revet build` (Revet `main`), then `./durin`. `./durin owner` prints an owner link. Settings: `.env.local`.
- Unit tests: `ctest --test-dir build`. A rule change needs a test.
- Forward auth and the auth host's pages read sessions, owner flags and host lists from memory while SQLite's WAL header in `-shm` is unchanged (`SessionCache` in `src/durin.hpp`). Any commit ends every cached answer; a connection inside a transaction never uses it. Keep new per-request reads behind it or on a read handle.
- Browser test, through a real proxy on an empty database: see the top of `tests/e2e/durin_browser.mjs`.
- A new setting, step or file in the install is a cost to every user: avoid it.

## How it works
1. Proxy: `/.durin/*` on any gated host goes to Durin; everything else passes forward auth → `GET /.durin/verify` (302 on failure) or `/.durin/auth-request` (401 + `Location`, for nginx).
2. Sign-in starts on the app host: verify answers a 302 (or 401 + `Location`) to `https://<app host>/.durin/start?rd=<path>`; `start` plants the `__Host-durin-nonce` cookie (keeping one the browser already holds, and only for a navigation: a signed-out page's fetch or beacon also lands on `start`, and a new nonce would void the sign-in under way, costing a second Continue) and sends the browser to the auth host with `n=<hash of the nonce>`; the auth host binds the one-time code to that hash; `callback` redeems it only with the matching cookie (login-CSRF defence). Never mint a code without a valid `n`.
   `verify` reads X-Forwarded-Host/-Uri, `auth-request` reads X-Original-URL; everything else goes by Host.
3. verify: a `__Host-durin` cookie naming a live session for that exact host → 200 + `DURIN_USER_HEADER: <name>`. Otherwise to the start address above.
4. Auth host: passkey sign-in (framework `web::auth::passkeys`, RP ID = auth host). Signed in + valid `rd` (https, an app host, no userinfo) + valid `n` → one-time code (60 s, single use, bound to the host and the nonce hash) → `https://<host>/.durin/callback?code=…&rd=/path`.
5. callback swaps the code for a host-only cookie on that host. No shared cookie: browsers refuse one on a bare public suffix, and host-only cookies leak less.
6. Every cookie names a row in `durin_sessions`; app-host rows hang off the sign-in row. Sign out revokes the sign-in and all its hosts; "Sign out everywhere" revokes all of the user's.
7. `GET /.durin/ask?domain=` (optional) answers Caddy's on-demand TLS check: the auth host always; otherwise any host under a single-label domain, or only the hosts in `DURIN_CERT_HOSTS` when that list is set.
8. Durin is a "Sign in with" provider, not single sign-on. Signed in at the auth host, an app's `?rd=&n=` shows "Sign in to <App> as <name>?" (`confirm_page`): Continue (`&go=1`) mints the code; "Use another account" posts `/logout` with `rd`, `n` and comes back to the sign-in page for that app. A passkey sign-in itself goes on with `go=1`; the sign-in page for an app opens the passkey prompt by itself (the app's Sign in was the click), with "remember me" as last chosen on that device. `<App>`: `DURIN_APP_NAMES` (`video=Video`, by host or first label), else the first label as is (`app_name`). Names are shown as stored, never capitalised.
9. An app signs out with a form on its own page: `POST /.durin/logout` (no CSRF token; `Sec-Fetch-Site`, else `Origin`, else `Referer` must name that host) ends that host's session only, clears its cookie, 303 to `/`. With the landing recipe in `docs/caddy-snippet.md`, a signed-out GET then gets the app's own `/_landing`.
10. Passkey on the app's own page: an app page with `<script src="/.durin/signin.js" defer>` (served on any host, cached an hour) turns a click on its `/.durin/start` link into the passkey prompt right there: `POST /.durin/passkey/options` (the framework's login challenge, RP ID = auth host), `navigator.credentials.get`, `POST /.durin/passkey/finish` (`finish_app_login`: origin must be exactly `https://<that host>`; then `sign_in_app` opens a sign-in with no auth-host cookie and this host's session under it, remembered unless the link says `data-remember="0"`), then `location.replace(rd)`. Browsers allow it only for origins the auth host lists at `/.well-known/webauthn` (`related_origins`: `durin_app_hosts`, filled by a signed-out forward-auth request from the proxy (`from_proxy`), by a redeemed code, by an in-page sign-in, plus `DURIN_CERT_HOSTS`; hosts someone signed in to come before those only asked for, the auth host's domain first, at most five sites). A cancelled prompt stays; any other failure follows the link (steps 2-5).
11. Envoy's ext_authz appends the request path to the check address, so `/.durin/verify/<path>` is answered by the 404 handler in `site_init.cpp` (Revet has no catch-all route); host and path come from `X-Forwarded-Host`/`-Uri`, which the Envoy config fills in.

## Rules
- Never gate the auth host.
- CSRF applies to everything except `/.durin/*` (GETs on other apps' hosts; Durin must not plant cookies there). `POST /.durin/logout` checks instead that the request came from a page on that host.
- Passkey routes answer only on the auth host and carry the framework's rate limits; the exceptions are `/.durin/passkey/*` on app hosts, which also refuse a POST not from a page on that host (`same_site_post`).
- A forward-auth request writes nothing but a sign-in's idle clock and, once per run, a host never seen (`AppHostsSeen`).
- Every response carries the no-store, no-referrer, no-framing headers (`secure_headers`; error answers and guards skip the global middleware, so they add them themselves); keep them.
- `install.sh` fetches Revet at `REVET_COMMIT` only, and only when the installed one lacks what its `grep` looks for: other apps may share that Revet, so it is never moved back. When Durin needs a newer Revet, change both: the commit (on Revet's GitHub `main`, Durin's tests passing) and the `grep`, to something only the newer one has.
- README, SECURITY.md and `docs/` describe Durin alone: no names of people, hosts or other projects.

## Layout
| File | Role |
|---|---|
| `src/durin.hpp` | Settings, original-request headers, host and return-URL checks, schema, sessions, codes, owners and invites, forward auth |
| `app/routes/.durin/` | `verify`, `auth-request` (forward auth), `start` (nonce, then auth host), `callback` (code → cookie), `ask` (on-demand TLS), `logout` (an app's own sign-out), `signin.js` and `passkey/options`, `passkey/finish` (the passkey on an app's own page) |
| `app/routes/.well-known/webauthn.cpp` | Auth host: the related origins that may use its passkeys |
| `app/routes/index.cpp` | Auth host: handoff, sign-in page (`#invite=` or a legacy `?invite=`), account page |
| `app/routes/passkey/` | WebAuthn options/finish for sign-in and registration |
| `app/routes/people/` | Owners: invite, cancel invite, remove person |
| `app/routes/logout.cpp`, `passkeys*.cpp` | Sign out, passkey list and removal |
| `app/components/ui.cpp`, `app/scripts/durin.js` | Pages; passkey ceremonies in the browser (no libraries) |
| `tests/test_durin.cpp` | Unit tests for `src/durin.hpp` on a throwaway SQLite database |
| `tests/test_passkey_here.cpp`, `tests/webauthn_soft_authenticator.hpp` | Sign-in on an app's page (origin, RP ID, challenge, counter) and the related-origins list; a software authenticator copied from Revet's tests |
| `tests/test_session_cache.cpp`, `test_schema.cpp`, `test_fast_paths.cpp` | The in-memory session cache (any commit, from any process, ends it), schema upgrades, fast helpers vs the plain way |
| `tests/test_hardening.cpp` | The generated routes, guards and error handlers over a socket: rate limits, headers on errors, a registration that fails half way |
| `tests/test_install.cpp` | `install.sh` in a throwaway home, every system command a stub |
| `tests/bench_durin.cpp`, `tests/golden/` | Benchmarks per operation (`build/bench_durin bench_<name>`) and a route-by-route golden transcript (`build/bench_durin`; `DURIN_GOLDEN_WRITE=1` rewrites it) |
| `tests/e2e/durin_browser.mjs` | Headless Chromium + virtual authenticator through a real proxy |
| `src/main.cpp` | Serve, or `owner` |
| `docs/proxies.md` | Caddy, Traefik, nginx, Envoy and HAProxy recipes |
| `docs/caddy-snippet.md` | Caddy: signed-out visitors get the app's own landing page |
