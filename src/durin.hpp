#pragma once

// Durin: one passkey sign-in at the auth host (e.g. auth.example.com) for every app host under its
// domains (*.example.com, *.home), behind any reverse proxy with forward auth.
//
// There is no shared cookie (browsers set none on a bare public suffix, and host-only cookies leak
// less). Instead:
//   1. The proxy's forward auth asks /.durin/verify (302 on failure: Caddy, Traefik) or
//      /.durin/auth-request (401 + Location: nginx auth_request). No valid cookie for that host:
//      off to the auth host.
//   2. The auth host, once signed in, mints a one-time code bound to the app host and sends the browser
//      to <app host>/.durin/callback?code=... (the proxy routes /.durin/* on every host to Durin).
//   3. The callback swaps the code for a host-only cookie on the app host.
// Every cookie names a server-side session row. App-host sessions hang off the sign-in session, so
// signing out at the auth host ends all of them at once.
//
// Passkeys, users and rate limits come from Revet's framework auth (web::auth).

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <compare>
#include <charconv>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <expected>
#include <memory>
#include <mutex>
#include <optional>
#include <ranges>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <sodium.h>

#include <revet/auth/passkeys.hpp>
#include <revet/auth/users.hpp>
#include <revet/crypto.hpp>
#include <revet/db/sqlite.hpp>
#include <revet/log.hpp>
#include <revet/rate_limit.hpp>
#include <revet/sanitize.hpp>
#include <revet/web.hpp>
#include <revet/webauthn.hpp>

namespace durin {

struct Settings {
    std::string auth_host;                // DURIN_AUTH_HOST (required): where sign-in happens, the passkey RP ID
    std::vector<std::string> domains;     // app hosts are <name>.<domain>: the auth host's own domain, then
                                          // DURIN_DOMAINS (comma separated)
    std::vector<std::string> cert_hosts;  // DURIN_CERT_HOSTS: if set, /.durin/ask approves only these app hosts
    std::string user_header = "Remote-User"; // DURIN_USER_HEADER: the header verify answers with the account name
    // DURIN_APP_NAMES: how the sign-in pages name an app, as `key=Name` pairs, comma separated. A key with a
    // dot is a whole host; one without is a host's first label (`money=Finance` names money.<any domain>).
    std::vector<std::pair<std::string, std::string>> app_names;
    long long idle_seconds = 5 * 60;      // DURIN_IDLE_SECONDS: unremembered sign-in ends after this much quiet
    long long max_seconds = 12 * 3600;    // DURIN_MAX_SECONDS: ... and after this long in any case
    long long remember_seconds = 30 * 86400; // DURIN_REMEMBER_SECONDS: "remember me" lasts this long
    long long code_seconds = 60;          // one-time code lifetime
    long long invite_seconds = 7 * 86400; // an invite link lasts this long, for one account
    long long owner_link_seconds = 3600;  // an owner link lasts this long
    long long touch_seconds = 15;         // write last_seen at most this often
};

inline constexpr std::string_view cookie_name = "__Host-durin";
// Set on an app host when a sign-in starts there, and required to finish it there: a hand-off code
// made in someone else's browser does not sign this browser in.
inline constexpr std::string_view nonce_cookie_name = "__Host-durin-nonce";

// DURIN_APP_NAMES as pairs: "video=Video, money = Finance" is {video, Video}, {money, Finance}. Keys are lower-cased;
// names are kept as written, inner spaces too. A part without '=', or with an empty side, is skipped.
inline auto app_names_from(std::string_view text) -> std::vector<std::pair<std::string, std::string>> {
    auto trim = [](std::string_view t) {
        while (!t.empty() && std::isspace(static_cast<unsigned char>(t.front())) != 0) {
            t.remove_prefix(1);
        }
        while (!t.empty() && std::isspace(static_cast<unsigned char>(t.back())) != 0) {
            t.remove_suffix(1);
        }
        return t;
    };
    std::vector<std::pair<std::string, std::string>> out;
    for (const auto part : text | std::views::split(',')) {
        const std::string_view entry{part};
        const auto eq = entry.find('=');
        if (eq == std::string_view::npos) {
            continue;
        }
        std::string key(trim(entry.substr(0, eq)));
        const auto name = trim(entry.substr(eq + 1));
        if (key.empty() || name.empty()) {
            continue;
        }
        std::ranges::transform(key, key.begin(), [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
        out.emplace_back(std::move(key), std::string(name));
    }
    return out;
}

inline auto settings() -> const Settings& {
    static const Settings s = [] {
        Settings c;
        auto text = [](const char* name, std::string& out) {
            if (const char* v = std::getenv(name); v != nullptr && *v != '\0') out = v;
        };
        auto number = [](const char* name, long long& out) {
            if (const char* v = std::getenv(name); v != nullptr) {
                const std::string_view sv(v);
                long long n = 0;
                const auto [ptr, ec] = std::from_chars(sv.data(), sv.data() + sv.size(), n);
                if (ec == std::errc{} && ptr == sv.data() + sv.size() && n > 0) out = n;
            }
        };
        text("DURIN_AUTH_HOST", c.auth_host);
        text("DURIN_USER_HEADER", c.user_header);
        std::string more, certs;
        text("DURIN_DOMAINS", more);
        text("DURIN_CERT_HOSTS", certs);
        for (auto* v : {&c.auth_host, &more, &certs}) {
            std::ranges::transform(*v, v->begin(), [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
        }
        auto split_list = [](std::string_view text, std::vector<std::string>& out) {
            for (const auto part : text | std::views::split(',')) {
                std::string d(std::string_view{part});
                std::erase_if(d, [](unsigned char ch) { return std::isspace(ch) != 0; });
                if (!d.empty()) out.push_back(std::move(d));
            }
        };
        if (const auto dot = c.auth_host.find('.'); dot != std::string::npos) c.domains.push_back(c.auth_host.substr(dot + 1));
        split_list(more, c.domains);
        split_list(certs, c.cert_hosts);
        number("DURIN_IDLE_SECONDS", c.idle_seconds);
        number("DURIN_MAX_SECONDS", c.max_seconds);
        number("DURIN_REMEMBER_SECONDS", c.remember_seconds);
        if (const char* v = std::getenv("DURIN_APP_NAMES"); v != nullptr) {
            c.app_names = app_names_from(v);
        }
        return c;
    }();
    return s;
}

// ── hosts and return addresses ───────────────────────────────────────────────

// ASCII only, as host names and account names are; std::tolower asks the C locale per byte.
inline auto lower(std::string_view s) -> std::string {
    std::string out(s);
    for (char& c : out) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + ('a' - 'A'));
    }
    return out;
}

// Equal, in time that depends only on the length. Eight bytes at a time.
inline auto same_secret(std::string_view a, std::string_view b) -> bool {
    if (a.size() != b.size()) return false;
    std::uint64_t diff = 0;
    while (a.size() >= 8) {
        std::uint64_t x = 0;
        std::uint64_t y = 0;
        std::memcpy(&x, a.data(), 8);
        std::memcpy(&y, b.data(), 8);
        diff |= x ^ y;
        a.remove_prefix(8);
        b.remove_prefix(8);
    }
    for (std::size_t i = 0; i < a.size(); ++i) {
        diff |= static_cast<std::uint64_t>(static_cast<unsigned char>(a.at(i)) ^ static_cast<unsigned char>(b.at(i)));
    }
    return diff == 0;
}

inline auto strip_port(std::string_view h) -> std::string {
    if (const auto comma = h.find(','); comma != std::string_view::npos) h = h.substr(0, comma);
    if (const auto colon = h.rfind(':'); colon != std::string_view::npos && !h.contains(']')) h = h.substr(0, colon);
    return lower(h);
}

// The host the browser asked for, without a port. Proxies pass Host through (docs/proxies.md).
inline auto request_host(const web::Request& req) -> std::string {
    return strip_port(req.headers.get_view("host"));
}

struct Original {
    std::string host; // without a port
    std::string_view path; // path and query as sent, in the request's headers; check it with is_local_path
};

// The browser's request that a forward-auth request asks about. Each endpoint reads only its own headers,
// which its proxies always overwrite, so a client cannot slip in the other style's. No trusted-proxy check
// is needed: the answer goes to whoever asked, so forging these headers gains nothing.

// /.durin/verify (Caddy, Traefik, Envoy): X-Forwarded-Host and X-Forwarded-Uri.
inline auto original_forwarded(const web::Request& req) -> Original {
    const auto h = req.headers.get_view("x-forwarded-host");
    return {.host = h.empty() ? request_host(req) : strip_port(h), .path = req.headers.get_view("x-forwarded-uri")};
}

// /.durin/auth-request (nginx, HAProxy): X-Original-URL: <scheme>://<host><path>. Anything else: no host.
inline auto original_url(const web::Request& req) -> Original {
    const auto url = req.headers.get_view("x-original-url");
    const auto sep = url.find("://");
    if (sep == std::string_view::npos) return {};
    const auto rest = url.substr(sep + 3);
    const auto slash = rest.find('/');
    const auto authority = rest.substr(0, slash);
    if (authority.contains('@')) return {};
    return {.host = strip_port(authority), .path = slash == std::string_view::npos ? std::string_view("/") : rest.substr(slash)};
}

// DNS labels: letters, digits and dashes, no empty label, no leading dash.
inline auto is_dns_name(std::string_view n) -> bool {
    if (n.empty() || n.size() > 253 || n.front() == '.' || n.back() == '.' || n.front() == '-' || n.contains("..")) return false;
    return std::ranges::all_of(n, [](char c) { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.'; });
}

// Whether `host` is <something>.<domain>.
inline auto under(std::string_view host, std::string_view domain) -> bool {
    return host.size() > domain.size() + 1 && host.ends_with(domain) && host.at(host.size() - domain.size() - 1) == '.';
}

// <label>(.<label>)*.<domain> for one of the domains, and not the auth host.
inline auto is_app_host(std::string_view host, const Settings& s = settings()) -> bool {
    if (host == s.auth_host || !is_dns_name(host)) return false;
    return std::ranges::any_of(s.domains, [&](const std::string& d) { return under(host, d); });
}

// /.durin/ask. The auth host always. With DURIN_CERT_HOSTS, only those app hosts. Otherwise any app host
// whose domain is a single label (a private suffix). A dotted domain would let strangers mint public
// certificates until the issuer's quota runs out.
inline auto ask_allowed(std::string_view domain, const Settings& s = settings()) -> bool {
    if (domain == s.auth_host) return true;
    if (!is_app_host(domain, s)) return false;
    if (!s.cert_hosts.empty()) {
        return std::ranges::find(s.cert_hosts, std::string(domain)) != s.cert_hosts.end();
    }
    return std::ranges::any_of(s.domains, [&](const std::string& d) {
        return !d.contains('.') && under(domain, d);
    });
}

// A path the callback may send the browser to on its own host: starts with one '/', no scheme-relative
// "//" or "/\", no control characters.
inline auto is_local_path(std::string_view p) -> bool {
    if (p.empty() || p.front() != '/' || p.size() > 4096) return false;
    if (p.size() > 1 && (p[1] == '/' || p[1] == '\\')) return false;
    return std::ranges::none_of(p, [](char c) { return static_cast<unsigned char>(c) < 0x20 || c == 0x7f; });
}

struct Target {
    std::string host;
    std::string path; // path and query, starts with '/'
};

// Where a sign-in should return to: https://<app host>[:443]<path>. Anything else (other schemes,
// other suffixes, the auth host itself, userinfo, odd paths) is refused, so this is no open redirect.
inline auto parse_target(std::string_view url, const Settings& s = settings()) -> std::optional<Target> {
    constexpr std::string_view scheme = "https://";
    if (!url.starts_with(scheme) || url.size() > 4096) return std::nullopt;
    auto rest = url.substr(scheme.size());
    const auto slash = rest.find('/');
    auto authority = rest.substr(0, slash);
    std::string path = slash == std::string_view::npos ? "/" : std::string(rest.substr(slash));
    if (authority.contains('@') || authority.contains('\\')) return std::nullopt;
    if (authority.ends_with(":443")) authority.remove_suffix(4);
    auto host = lower(authority);
    if (!is_app_host(host, s) || !is_local_path(path)) return std::nullopt;
    return Target{std::move(host), std::move(path)};
}

// ── secrets ──────────────────────────────────────────────────────────────────

inline auto random_token() -> std::string {
    web::crypto::init();
    std::array<unsigned char, 32> raw{};
    randombytes_buf(raw.data(), raw.size());
    return web::webauthn::base64url_encode(std::string_view(reinterpret_cast<const char*>(raw.data()), raw.size()));
}

inline auto random_id() -> std::string {
    web::crypto::init();
    std::array<unsigned char, 16> raw{};
    randombytes_buf(raw.data(), raw.size());
    std::string hex(raw.size() * 2 + 1, '\0');
    sodium_bin2hex(hex.data(), hex.size(), raw.data(), raw.size());
    hex.pop_back();
    return hex;
}

inline auto hash(std::string_view token) -> std::string {
    web::crypto::init();
    std::array<unsigned char, crypto_hash_sha256_BYTES> d{};
    crypto_hash_sha256(d.data(), reinterpret_cast<const unsigned char*>(token.data()), token.size());
    std::string hex(d.size() * 2 + 1, '\0');
    sodium_bin2hex(hex.data(), hex.size(), d.data(), d.size());
    hex.pop_back();
    return hex;
}

inline auto now() -> long long {
    return web::auth::detail::now();
}

// An app's key: its host's first label ("video.example.com" and "video.lab" are both "video").
inline auto app_key(std::string_view host) -> std::string {
    return lower(host.substr(0, host.find('.')));
}

// An app key as typed or sent by a form: a DNS label, else empty.
inline auto clean_app_key(std::string_view key) -> std::string {
    auto k = lower(key);
    if (k.empty() || k.size() > 63 || k.front() == '-' || k.back() == '-') return {};
    for (const char c : k) {
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-')) return {};
    }
    return k;
}

// ── schema ───────────────────────────────────────────────────────────────────

// Which apps each account may use. Owners may use every app and have no rows. Before this table every
// account could open every app, so it is made with what each one used, which cuts no one off; an account
// with no app session left (they are cleared a day after they end) gets every app known here. All in one
// transaction: a first start cut short is done over by the next.
template<typename H>
void create_access(H& h, const Settings& s = settings()) {
    web::auth::detail::Tx<H> tx(h);
    if (h.template scalar<long long>("SELECT COUNT(*) FROM sqlite_schema WHERE name = 'durin_access'").value_or(0) > 0) return;
    h.exec("CREATE TABLE durin_access ("
           " user_id TEXT NOT NULL REFERENCES auth_users(id) ON DELETE CASCADE,"
           " app TEXT NOT NULL,"
           " PRIMARY KEY (user_id, app)) WITHOUT ROWID");
    const std::string app = "substr(s.host, 1, instr(s.host, '.') - 1)";
    const std::string sessions = " FROM durin_sessions s WHERE s.parent_id IS NOT NULL AND instr(s.host, '.') > 1";
    std::vector<std::string> known;
    for (auto& [key] : h.template query_as<std::string>("SELECT DISTINCT " + app + sessions)) known.push_back(std::move(key));
    for (const auto& host : s.cert_hosts) {
        if (host != s.auth_host) known.push_back(app_key(host));
    }
    for (const auto& [key, name] : s.app_names) known.push_back(app_key(key));
    const auto members = h.template query_as<std::string>(
        "SELECT user_id FROM durin_users u WHERE owner = 0 AND NOT EXISTS (SELECT 1" + sessions + " AND s.user_id = u.user_id)");
    h.exec("INSERT OR IGNORE INTO durin_access (user_id, app) SELECT s.user_id, " + app + sessions +
           " AND s.user_id IN (SELECT user_id FROM durin_users WHERE owner = 0)");
    for (const auto& [id] : members) {
        for (const auto& key : known) {
            if (const auto k = clean_app_key(key); !k.empty()) h.exec("INSERT OR IGNORE INTO durin_access (user_id, app) VALUES (?, ?)", id, k);
        }
    }
    tx.commit();
}

// After web::auth::create_schema and passkeys::create_schema.
template<typename H>
void create_schema(H& h) {
    h.exec("CREATE TABLE IF NOT EXISTS durin_users ("
           " user_id TEXT PRIMARY KEY REFERENCES auth_users(id) ON DELETE CASCADE,"
           " name TEXT NOT NULL UNIQUE,"
           " owner SMALLINT NOT NULL DEFAULT 0,"
           " created_at BIGINT NOT NULL)");
    if (h.template scalar<long long>("SELECT COUNT(*) FROM pragma_table_info('durin_users') WHERE name = 'owner'").value_or(0) == 0) {
        h.exec("ALTER TABLE durin_users ADD COLUMN owner SMALLINT NOT NULL DEFAULT 0");
    }
    // Links are short-lived, so a table from before owner links is simply replaced.
    if (h.template scalar<long long>("SELECT COUNT(*) FROM pragma_table_info('durin_invites') WHERE name = 'owner'").value_or(0) == 0) {
        h.exec("DROP TABLE IF EXISTS durin_invites");
    }
    // created_by NULL: an owner link made on the server's command line.
    h.exec("CREATE TABLE IF NOT EXISTS durin_invites ("
           " id TEXT PRIMARY KEY,"
           " code_hash TEXT NOT NULL UNIQUE,"
           " created_by TEXT REFERENCES auth_users(id) ON DELETE CASCADE,"
           " owner SMALLINT NOT NULL DEFAULT 0,"
           " created_at BIGINT NOT NULL,"
           " expires_at BIGINT NOT NULL)");
    // parent_id NULL: a sign-in at the auth host. Otherwise: an app host's session under that sign-in.
    h.exec("CREATE TABLE IF NOT EXISTS durin_sessions ("
           " id TEXT PRIMARY KEY,"
           " token_hash TEXT NOT NULL UNIQUE,"
           " user_id TEXT NOT NULL REFERENCES auth_users(id) ON DELETE CASCADE,"
           " host TEXT NOT NULL,"
           " parent_id TEXT REFERENCES durin_sessions(id) ON DELETE CASCADE,"
           " remember SMALLINT NOT NULL,"
           " created_at BIGINT NOT NULL,"
           " last_seen_at BIGINT NOT NULL,"
           " expires_at BIGINT NOT NULL,"
           " revoked_at BIGINT)");
    h.exec("CREATE INDEX IF NOT EXISTS durin_sessions_parent ON durin_sessions (parent_id)");
    h.exec("CREATE INDEX IF NOT EXISTS durin_sessions_user ON durin_sessions (user_id)");
    // Codes live a minute, so an older table is simply replaced. WITHOUT ROWID: the code's hash is the
    // only key, so a minted or spent code writes one b-tree, not a table and its key index.
    if (h.template scalar<long long>("SELECT COUNT(*) FROM sqlite_schema WHERE name = 'durin_codes' AND sql LIKE '%WITHOUT ROWID%'").value_or(0) == 0) {
        h.exec("DROP TABLE IF EXISTS durin_codes");
    }
    h.exec("CREATE TABLE IF NOT EXISTS durin_codes ("
           " code_hash TEXT PRIMARY KEY,"
           " parent_id TEXT NOT NULL REFERENCES durin_sessions(id) ON DELETE CASCADE,"
           " host TEXT NOT NULL,"
           " nonce_hash TEXT NOT NULL DEFAULT '',"
           " expires_at BIGINT NOT NULL) WITHOUT ROWID");
    h.exec("CREATE INDEX IF NOT EXISTS durin_codes_expiry ON durin_codes (expires_at)"); // for mint_code
    // Invites name the apps they let the new account into (comma-separated app keys, see app_key).
    if (h.template scalar<long long>("SELECT COUNT(*) FROM pragma_table_info('durin_invites') WHERE name = 'apps'").value_or(0) == 0) {
        h.exec("ALTER TABLE durin_invites ADD COLUMN apps TEXT NOT NULL DEFAULT ''");
    }
    create_access(h);
    // App hosts, for the related origins the auth host lists for passkeys. used: someone has signed in
    // there; otherwise a signed-out visitor asked for it, which anyone can do with any name.
    h.exec("CREATE TABLE IF NOT EXISTS durin_app_hosts (host TEXT PRIMARY KEY, first_at BIGINT NOT NULL,"
           " used SMALLINT NOT NULL DEFAULT 0) WITHOUT ROWID");
    if (h.template scalar<long long>("SELECT COUNT(*) FROM pragma_table_info('durin_app_hosts') WHERE name = 'used'").value_or(0) == 0) {
        h.exec("ALTER TABLE durin_app_hosts ADD COLUMN used SMALLINT NOT NULL DEFAULT 0");
    }
    h.exec("INSERT INTO durin_app_hosts (host, first_at, used)"
           " SELECT host, MIN(created_at), 1 FROM durin_sessions WHERE parent_id IS NOT NULL GROUP BY host"
           " ON CONFLICT (host) DO UPDATE SET used = 1");
}

// Remember an app host someone has signed in to.
template<typename H>
auto note_app_host(H& h, std::string_view host, long long t = now()) -> void {
    h.exec("INSERT INTO durin_app_hosts (host, first_at, used) VALUES (?, ?, 1) ON CONFLICT (host) DO UPDATE SET used = 1 WHERE used = 0",
           std::string(host), t);
}

inline constexpr long long max_unused_hosts = 256;

// Remember an app host a signed-out visitor asked for. Only those asked for last are kept.
template<typename H>
auto note_asked_host(H& h, std::string_view host, long long t = now()) -> void {
    web::auth::detail::Tx<H> tx(h);
    h.exec("INSERT INTO durin_app_hosts (host, first_at, used) VALUES (?, ?, 0)"
           " ON CONFLICT (host) DO UPDATE SET first_at = excluded.first_at WHERE used = 0", std::string(host), t);
    h.exec("DELETE FROM durin_app_hosts WHERE used = 0 AND host <> ?1 AND host NOT IN"
           " (SELECT host FROM durin_app_hosts WHERE used = 0 AND host <> ?1 ORDER BY first_at DESC, host LIMIT ?2)",
           std::string(host), max_unused_hosts - 1);
    tx.commit();
}

// ── users ────────────────────────────────────────────────────────────────────

template<typename H>
auto user_count(H& h) -> long long {
    return h.template scalar<long long>("SELECT COUNT(*) FROM durin_users").value_or(0);
}

template<typename H>
auto owner_count(H& h) -> long long {
    return h.template scalar<long long>("SELECT COUNT(*) FROM durin_users WHERE owner = 1").value_or(0);
}

template<typename H>
auto name_of(H& h, std::string_view user_id) -> std::string {
    return h.template scalar<std::string>("SELECT name FROM durin_users WHERE user_id = ?", std::string(user_id)).value_or("");
}

template<typename H>
auto id_of(H& h, std::string_view name) -> std::optional<std::string> {
    return h.template scalar<std::string>("SELECT user_id FROM durin_users WHERE name = ?", lower(name));
}

template<typename H>
auto name_taken(H& h, std::string_view name) -> bool {
    return h.template scalar<long long>("SELECT COUNT(*) FROM durin_users WHERE name = ?", std::string(name)).value_or(0) > 0;
}

// a-z, 0-9, '.', '_', '-'; 1 to 32 characters. It becomes the Remote-User header.
inline auto valid_name(std::string_view n) -> bool {
    return !n.empty() && n.size() <= 32 &&
           std::ranges::all_of(n, [](char c) { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'; });
}

template<typename H>
auto add_user(H& h, std::string_view user_id, std::string_view name, bool owner, long long t = now()) -> bool {
    if (name_taken(h, name)) return false;
    h.exec("INSERT INTO durin_users (user_id, name, owner, created_at) VALUES (?, ?, ?, ?)", std::string(user_id), std::string(name),
           owner ? 1 : 0, t);
    return true;
}

// ── which apps an account may use ────────────────────────────────────────────

template<typename H>
auto allowed(H& h, std::string_view user_id, std::string_view host) -> bool {
    return h.template scalar<long long>("SELECT (SELECT owner FROM durin_users WHERE user_id = ?) = 1"
                                        " OR EXISTS (SELECT 1 FROM durin_access WHERE user_id = ? AND app = ?)",
                                        std::string(user_id), std::string(user_id), app_key(host))
               .value_or(0) != 0;
}

template<typename H>
auto apps_of(H& h, std::string_view user_id) -> std::vector<std::string> {
    std::vector<std::string> out;
    for (auto& [app] : h.template query_as<std::string>("SELECT app FROM durin_access WHERE user_id = ? ORDER BY app", std::string(user_id))) {
        out.push_back(std::move(app));
    }
    return out;
}

template<typename H>
auto grant(H& h, std::string_view user_id, std::string_view app) -> bool {
    const auto k = clean_app_key(app);
    if (k.empty() || name_of(h, user_id).empty()) return false;
    h.exec("INSERT OR IGNORE INTO durin_access (user_id, app) VALUES (?, ?)", std::string(user_id), k);
    return true;
}

template<typename H>
auto ungrant(H& h, std::string_view user_id, std::string_view app) -> void {
    h.exec("DELETE FROM durin_access WHERE user_id = ? AND app = ?", std::string(user_id), clean_app_key(app));
}

// An app an owner can hand out: its name, and the app keys it answers on ("git" and "code" for one
// app). With DURIN_APP_NAMES set, taken only from there, so hosts that are gone or never were apps don't
// show; without it, the apps someone has signed in to and DURIN_CERT_HOSTS, by their keys.
struct App {
    std::string name;
    std::vector<std::string> keys;
    // The keys joined with '.', which no key holds: one value for a form or a button.
    [[nodiscard]] auto joined() const -> std::string {
        std::string out;
        for (const auto& k : keys) out += (out.empty() ? "" : ".") + k;
        return out;
    }
};

inline auto named_apps(const Settings& s = settings()) -> std::vector<App> {
    std::vector<App> out;
    for (const auto& [k, name] : s.app_names) {
        const auto key = clean_app_key(app_key(k));
        if (key.empty()) continue;
        auto it = std::ranges::find(out, name, &App::name);
        if (it == out.end()) {
            out.push_back({name, {key}});
        } else if (std::ranges::find(it->keys, key) == it->keys.end()) {
            it->keys.push_back(key);
        }
    }
    std::ranges::sort(out, {}, &App::name);
    return out;
}

template<typename H>
auto apps_on_offer(H& h, const Settings& s = settings()) -> std::vector<App> {
    if (auto named = named_apps(s); !named.empty()) return named;
    std::vector<std::string> hosts;
    for (auto& [host] : h.template query_as<std::string>("SELECT host FROM durin_app_hosts WHERE used = 1")) hosts.push_back(std::move(host));
    hosts.insert(hosts.end(), s.cert_hosts.begin(), s.cert_hosts.end());
    std::vector<App> out;
    for (const auto& host : hosts) {
        const auto key = clean_app_key(app_key(host));
        if (key.empty() || !is_app_host(host, s) || std::ranges::find(out, key, &App::name) != out.end()) continue;
        out.push_back({key, {key}});
    }
    std::ranges::sort(out, {}, &App::name);
    return out;
}

// The apps to show for an account: those on offer, and any it has that is not among them, so that
// every grant can be seen and taken away.
inline auto with_granted(std::vector<App> apps, const std::vector<std::string>& granted) -> std::vector<App> {
    for (const auto& key : granted) {
        if (std::ranges::none_of(apps, [&](const App& a) { return std::ranges::find(a.keys, key) != a.keys.end(); })) {
            apps.push_back({key, {key}});
        }
    }
    return apps;
}

// The app keys in a joined value ("code.git").
inline auto split_keys(std::string_view joined) -> std::vector<std::string> {
    std::vector<std::string> out;
    for (const auto part : std::views::split(joined, '.')) {
        if (auto k = clean_app_key(std::string_view(part.begin(), part.end())); !k.empty()) out.push_back(std::move(k));
    }
    return out;
}

// ── sessions ─────────────────────────────────────────────────────────────────

struct Who {
    std::string user_id;
    std::string name;
    std::string session_id; // the row the cookie names
    std::string parent_id;  // the sign-in it belongs to (== session_id at the auth host)
    bool remember = false;
};

struct Started {
    std::string token; // cookie value
    std::string session_id;
};

// Whether to clear out rows that ended over a day ago: at most once an hour. They are dead weight, not
// live sessions, so nothing reads them; the sweep reads both tables end to end, which is too much to
// pay on every sign-in.
inline auto sweep_due(long long t) -> bool {
    static std::atomic<long long> last{0};
    constexpr long long every = 3600;
    auto prev = last.load(std::memory_order_relaxed);
    if (t >= prev && t - prev < every) return false;
    return last.compare_exchange_strong(prev, t, std::memory_order_relaxed);
}

// A sign-in at the auth host, after a passkey check.
template<typename H>
auto sign_in(H& h, std::string_view user_id, bool remember, const Settings& s = settings(), long long t = now()) -> Started {
    if (sweep_due(t)) {
        h.exec("DELETE FROM durin_sessions WHERE expires_at < ? OR revoked_at < ?", t - 86400, t - 86400);
        h.exec("DELETE FROM durin_codes WHERE expires_at < ?", t);
        // Sign-ups that stopped between the passkey and the name (a crash, a held database): no name, so
        // they can never sign in. An hour old, so not one being made now.
        h.exec("DELETE FROM auth_users WHERE created_at < ? AND NOT EXISTS (SELECT 1 FROM durin_users u WHERE u.user_id = auth_users.id)",
               t - 3600);
    }
    const auto id = random_id();
    const auto token = random_token();
    const long long expires = t + (remember ? s.remember_seconds : s.max_seconds);
    h.exec("INSERT INTO durin_sessions (id, token_hash, user_id, host, parent_id, remember, created_at, last_seen_at, expires_at)"
           " VALUES (?, ?, ?, ?, NULL, ?, ?, ?, ?)",
           id, hash(token), std::string(user_id), s.auth_host, remember ? 1 : 0, t, t, expires);
    return {token, id};
}

// What a cookie names, read without writing: the session, and whether its sign-in's idle clock is due
// a write (touch).
struct Seen {
    Who who;
    bool touch_due = false;
};

// What the database says about one cookie's session and its sign-in.
struct SessionRow {
    std::string sid;
    std::string user_id;
    std::string host;
    std::string parent;
    std::string name;
    long long remember = 0;
    long long last_seen = 0;
    long long expires = 0;
    long long s_expires = 0;
    bool revoked = false; // the session or its sign-in
    bool allowed = true;  // the account may use this host's app (always, at the auth host)
};

template<typename H>
auto session_row(H& h, const std::string& token_hash) -> std::optional<SessionRow> {
    // One statement: each is its own read transaction, and taking and dropping SQLite's shared lock is
    // most of the cost of a point read.
    auto rows = h.template query_as<std::string, std::string, std::string, std::string, long long, long long, long long,
                                    std::optional<long long>, std::optional<long long>, long long, std::string, long long>(
        "SELECT s.id, s.user_id, s.host, p.id, p.remember, p.last_seen_at, p.expires_at, p.revoked_at, s.revoked_at, s.expires_at,"
        " COALESCE(u.name, ''),"
        " s.parent_id IS NULL OR COALESCE(u.owner, 0) = 1 OR EXISTS (SELECT 1 FROM durin_access a"
        "  WHERE a.user_id = s.user_id AND a.app = substr(s.host, 1, instr(s.host, '.') - 1))"
        " FROM durin_sessions s JOIN durin_sessions p ON p.id = COALESCE(s.parent_id, s.id)"
        " LEFT JOIN durin_users u ON u.user_id = s.user_id"
        " WHERE s.token_hash = ? AND p.parent_id IS NULL",
        token_hash);
    if (rows.empty()) return std::nullopt;
    auto& [sid, user_id, row_host, parent, remember, last_seen, expires, p_revoked, s_revoked, s_expires, name, allowed] = rows.front();
    return SessionRow{.sid = std::move(sid),
                      .user_id = std::move(user_id),
                      .host = std::move(row_host),
                      .parent = std::move(parent),
                      .name = std::move(name),
                      .remember = remember,
                      .last_seen = last_seen,
                      .expires = expires,
                      .s_expires = s_expires,
                      .revoked = p_revoked.has_value() || s_revoked.has_value(),
                      .allowed = allowed != 0};
}

// Whether a session row lets its cookie in at `host` at time `t`.
inline auto admits(const SessionRow& r, std::string_view host, const Settings& s, long long t) -> bool {
    if (r.host != host || r.revoked || !r.allowed || t >= r.expires || t >= r.s_expires) return false;
    return r.remember != 0 || t - r.last_seen < s.idle_seconds;
}

inline auto judge(const SessionRow& r, std::string_view host, const Settings& s, long long t) -> std::optional<Seen> {
    if (!admits(r, host, s, t)) return std::nullopt;
    return Seen{.who = Who{.user_id = r.user_id, .name = r.name, .session_id = r.sid, .parent_id = r.parent, .remember = r.remember != 0},
                .touch_due = t - r.last_seen >= s.touch_seconds};
}

inline auto token_ok(std::string_view token) -> bool {
    return !token.empty() && token.size() <= 128;
}

struct HostSession {
    std::string host;
    long long created_at = 0;
};

// Session rows kept in memory for forward auth, which asks about the same few cookies on every
// request. An entry is good only while the database is unchanged since it was read. SQLite's
// write-ahead log keeps a header in shared memory (the -shm file, mapped by every connection of every
// process): each commit appends frames and rewrites it, so its first copy (48 bytes: frame count,
// salts, checksums) stands for "unchanged" (https://sqlite.org/walformat.html). Reading it is a memory
// load, against a read transaction (two lock calls on that file) and a query. The stamp is taken
// before the row is read, so a commit in between only makes the entry stale sooner. If the file
// cannot be mapped, nothing is cached.
class SessionCache {
public:
    using Stamp = std::array<std::uint64_t, 6>; // the header's first copy: 48 bytes

    SessionCache() = default;
    SessionCache(const SessionCache&) = delete;
    SessionCache(SessionCache&&) = delete;
    auto operator=(const SessionCache&) -> SessionCache& = delete;
    auto operator=(SessionCache&&) -> SessionCache& = delete;
    ~SessionCache() {
        if (void* m = map_.load(std::memory_order_acquire); m != nullptr) ::munmap(m, k_map);
    }

    // The database's file; maps its -shm once. A cache serves one database only.
    void watch(const std::string& db_path) {
        std::call_once(once_, [&] {
            db_ = db_path;
            const int fd = ::open((db_path + "-shm").c_str(), O_RDONLY | O_CLOEXEC); // NOLINT(*-vararg): POSIX open
            if (fd < 0) return;
            struct stat st {};
            if (::fstat(fd, &st) == 0 && std::cmp_greater_equal(st.st_size, k_map)) {
                void* m = ::mmap(nullptr, k_map, PROT_READ, MAP_SHARED, fd, 0); // NOLINT(misc-const-correctness): munmap takes void*
                if (m != MAP_FAILED) map_.store(m, std::memory_order_release);
            }
            ::close(fd);
        });
    }

    // Whether rows read on connection `c` may be kept here: it is the database this cache watches, and
    // no transaction is open on it.
    [[nodiscard]] auto serves(sqlite3* c) -> bool {
        // Inside a transaction the connection may see its own writes, which the header does not show yet.
        if (sqlite3_get_autocommit(c) == 0) return false;
        const char* f = sqlite3_db_filename(c, "main");
        if (f == nullptr || *f == '\0') return false;
        watch(f);
        return map_.load(std::memory_order_acquire) != nullptr && db_ == f;
    }

    [[nodiscard]] auto stamp() const -> std::optional<Stamp> {
        const void* m = map_.load(std::memory_order_acquire);
        if (m == nullptr) return std::nullopt;
        // Another process writes these words: read each once, whole (the mapping is page aligned).
        const std::span words(static_cast<const std::uint64_t*>(m), std::tuple_size_v<Stamp>);
        Stamp out{};
        std::ranges::transform(words, out.begin(), [](const std::uint64_t& w) { return __atomic_load_n(&w, __ATOMIC_RELAXED); });
        std::atomic_thread_fence(std::memory_order_acquire);
        return out;
    }

    using Row = std::shared_ptr<const SessionRow>; // nullptr: no such session

    // What a cookie named while the database was at `at`; std::nullopt if not known. Found by a keyed
    // hash of the cookie and confirmed by a constant-time compare, so a hit costs no SHA-256.
    [[nodiscard]] auto get(std::string_view token, const Stamp& at) -> std::optional<Row> {
        const auto key = key_of(token);
        auto& sh = shard(key);
        const std::scoped_lock lock(sh.mu);
        const auto it = sh.rows.find(key);
        if (it == sh.rows.end() || it->second.at != at || !same_secret(it->second.token, token)) {
            return std::nullopt;
        }
        return it->second.row;
    }

    void put(std::string_view token, const Stamp& at, Row row) {
        const auto key = key_of(token);
        auto& sh = shard(key);
        const std::scoped_lock lock(sh.mu);
        if (sh.rows.size() >= k_per_shard) sh.rows.clear(); // bounded: random cookies cannot grow it
        sh.rows.insert_or_assign(key, Entry{.at = at, .token = std::string(token), .row = std::move(row)});
    }

    // Other answers kept under the same rule, by a key that is not secret (a user or sign-in id).
    template<typename V>
    class Memo {
    public:
        [[nodiscard]] auto get(std::string_view key, const Stamp& at) -> std::optional<V> {
            const std::scoped_lock lock(mu_);
            const auto it = map_.find(key);
            if (it == map_.end() || it->second.first != at) return std::nullopt;
            return it->second.second;
        }
        void put(std::string_view key, const Stamp& at, V value) {
            const std::scoped_lock lock(mu_);
            if (map_.size() >= 4096) map_.clear();
            map_.insert_or_assign(std::string(key), std::pair{at, std::move(value)});
        }

    private:
        struct Hash {
            using is_transparent = void;
            auto operator()(std::string_view k) const noexcept -> std::size_t { return std::hash<std::string_view>{}(k); }
        };
        std::mutex mu_;
        std::unordered_map<std::string, std::pair<Stamp, V>, Hash, std::equal_to<>> map_;
    };
    auto owners() -> Memo<bool>& {
        return owners_;
    }
    auto hosts() -> Memo<std::vector<HostSession>>& {
        return hosts_;
    }

private:
    Memo<bool> owners_;
    Memo<std::vector<HostSession>> hosts_;
    using Key = std::array<std::uint64_t, 2>;
    struct KeyHash {
        auto operator()(const Key& k) const noexcept -> std::size_t { return static_cast<std::size_t>(std::get<0>(k)); }
    };
    struct Entry {
        Stamp at{};
        std::string token;
        Row row;
    };
    static constexpr std::size_t k_shards = 256; // 8 request threads rarely meet on one lock
    static constexpr std::size_t k_per_shard = 64; // 16k entries in all
    struct Shard {
        std::mutex mu;
        std::unordered_map<Key, Entry, KeyHash> rows;
    };
    auto key_of(std::string_view token) const -> Key {
        Key k{};
        crypto_shorthash_siphashx24(reinterpret_cast<unsigned char*>(k.data()), reinterpret_cast<const unsigned char*>(token.data()),
                                    token.size(), secret_.data());
        return k;
    }
    auto shard(const Key& k) -> Shard& {
        return shards_.at(std::get<1>(k) % k_shards);
    }
    static auto make_secret() -> std::array<unsigned char, crypto_shorthash_siphashx24_KEYBYTES> {
        web::crypto::init();
        std::array<unsigned char, crypto_shorthash_siphashx24_KEYBYTES> k{};
        randombytes_buf(k.data(), k.size());
        return k;
    }
    static constexpr std::size_t k_map = 4096; // the -shm file's first page holds the header
    std::once_flag once_;
    std::string db_;
    std::atomic<void*> map_{nullptr}; // set once by watch(), read by every request
    std::array<unsigned char, crypto_shorthash_siphashx24_KEYBYTES> secret_ = make_secret();
    std::array<Shard, k_shards> shards_{};
};

inline auto session_cache() -> SessionCache& {
    static SessionCache c;
    return c;
}

// The row a cookie names, from `cache` while the database is unchanged, else from `h`.
template<typename H>
auto cached_row(H& h, std::string_view token, SessionCache& cache = session_cache()) -> SessionCache::Row {
    const bool kept = cache.serves(h.native());
    const auto before = kept ? cache.stamp() : std::nullopt;
    if (auto known = before ? cache.get(token, *before) : std::nullopt) return std::move(*known);
    SessionCache::Row row;
    if (auto found = session_row(h, hash(token))) row = std::make_shared<const SessionRow>(std::move(*found));
    if (before) cache.put(token, *before, row);
    return row;
}

// An answer from `memo` while the database is unchanged, else `load()` on `h`.
template<typename V, typename H, typename Load>
auto remembered(H& h, SessionCache::Memo<V>& memo, std::string_view key, const Load& load, SessionCache& cache = session_cache()) -> V {
    const auto before = cache.serves(h.native()) ? cache.stamp() : std::nullopt;
    if (before) {
        if (auto known = memo.get(key, *before)) return std::move(*known);
    }
    V value = load();
    if (before) memo.put(key, *before, value);
    return value;
}

// Keep a sign-in's idle clock running.
template<typename H>
auto touch(H& h, std::string_view parent_id, long long t = now()) -> void {
    h.exec("UPDATE durin_sessions SET last_seen_at = ? WHERE id = ?", t, std::string(parent_id));
}

// look, then touch when due, on one write handle.
template<typename H>
auto check(H& h, std::string_view token, std::string_view host, const Settings& s = settings(), long long t = now()) -> std::optional<Who> {
    if (!token_ok(token)) return std::nullopt;
    const auto row = cached_row(h, token);
    if (!row) return std::nullopt;
    auto seen = judge(*row, host, s, t);
    if (!seen) return std::nullopt;
    if (seen->touch_due) touch(h, seen->who.parent_id, t);
    return std::move(seen->who);
}

// The nonce hash a sign-in carries from the app host to the auth host: 64 lower-case hex digits.
inline auto is_nonce_hash(std::string_view n) -> bool {
    return n.size() == 64 && std::ranges::all_of(n, [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); });
}

// A one-time code that lets `host` open a session under the sign-in `parent_id`, for the browser
// that holds the nonce whose hash is `nonce_hash`. Clears the expired ones, so only about a minute's
// codes are ever kept.
template<typename H>
auto mint_code(H& h, std::string_view parent_id, std::string_view host, std::string_view nonce_hash, const Settings& s = settings(),
               long long t = now()) -> std::string {
    const auto code = random_token();
    h.exec("DELETE FROM durin_codes WHERE expires_at <= ?", t);
    h.exec("INSERT INTO durin_codes (code_hash, parent_id, host, nonce_hash, expires_at) VALUES (?, ?, ?, ?, ?)", hash(code),
           std::string(parent_id), std::string(host), std::string(nonce_hash), t + s.code_seconds);
    return code;
}

struct Redeemed {
    Started started;
    bool remember = false;
    long long expires_at = 0;
};

// Spend a code at `host`, by the browser holding `nonce`. Single use: it is gone whether or not it
// was for this host or this browser.
template<typename H>
auto redeem_code(H& h, std::string_view code, std::string_view host, std::string_view nonce, const Settings& s = settings(),
                 long long t = now()) -> std::optional<Redeemed> {
    if (code.empty() || code.size() > 128) return std::nullopt;
    web::auth::detail::Tx<H> tx(h);
    const auto rows = h.template query_as<std::string, std::string, std::string>(
        "DELETE FROM durin_codes WHERE code_hash = ? AND expires_at > ? RETURNING parent_id, host, nonce_hash", hash(code), t);
    if (rows.empty()) {
        tx.commit();
        return std::nullopt;
    }
    const auto& [parent, code_host, bound] = rows.front();
    const auto p = h.template query_as<std::string, long long, long long, long long, std::optional<long long>>(
        "SELECT user_id, remember, last_seen_at, expires_at, revoked_at FROM durin_sessions WHERE id = ? AND parent_id IS NULL", parent);
    if (code_host != host || p.empty() || nonce.empty() || nonce.size() > 128 || !web::crypto::secure_eq(hash(nonce), bound)) {
        tx.commit();
        return std::nullopt;
    }
    const auto& [user_id, remember, last_seen, expires, revoked] = p.front();
    if (revoked || t >= expires || (remember == 0 && t - last_seen >= s.idle_seconds)) {
        tx.commit();
        return std::nullopt;
    }
    const auto id = random_id();
    const auto token = random_token();
    h.exec("INSERT INTO durin_sessions (id, token_hash, user_id, host, parent_id, remember, created_at, last_seen_at, expires_at)"
           " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
           id, hash(token), user_id, std::string(host), parent, remember, t, t, expires);
    note_app_host(h, host, t);
    tx.commit();
    return Redeemed{{token, id}, remember != 0, expires};
}

// End a sign-in and every app-host session under it.
template<typename H>
auto sign_out(H& h, std::string_view parent_id, long long t = now()) -> void {
    h.exec("UPDATE durin_sessions SET revoked_at = ? WHERE (id = ? OR parent_id = ?) AND revoked_at IS NULL", t, std::string(parent_id),
           std::string(parent_id));
    h.exec("DELETE FROM durin_codes WHERE parent_id = ?", std::string(parent_id));
}

// Sign out of one app: end that host's session only. The sign-in at the auth host and every other
// app stay, as with any "Sign in with" provider. False if the cookie names no session for `host`.
template<typename H>
auto sign_out_app(H& h, std::string_view token, std::string_view host, long long t = now()) -> bool {
    if (!token_ok(token)) {
        return false;
    }
    const auto row = session_row(h, hash(token));
    if (!row || row->host != host || row->sid == row->parent) {
        return false;
    }
    h.exec("UPDATE durin_sessions SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL", t, row->sid);
    return true;
}

// End every sign-in the user has, on every device.
template<typename H>
auto sign_out_everywhere(H& h, std::string_view user_id, long long t = now()) -> void {
    h.exec("UPDATE durin_sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL", t, std::string(user_id));
    h.exec("DELETE FROM durin_codes WHERE parent_id IN (SELECT id FROM durin_sessions WHERE user_id = ?)", std::string(user_id));
}

// The app hosts this sign-in has opened, newest first.
template<typename H>
auto hosts_of(H& h, std::string_view parent_id) -> std::vector<HostSession> {
    return remembered(h, session_cache().hosts(), parent_id, [&] {
        std::vector<HostSession> out;
        for (auto& [host, created] : h.template query_as<std::string, long long>(
                 "SELECT host, MAX(created_at) FROM durin_sessions WHERE parent_id = ? AND revoked_at IS NULL GROUP BY host ORDER BY 2 DESC",
                 std::string(parent_id))) {
            out.push_back({std::move(host), created});
        }
        return out;
    });
}

// ── owners, people and invites ───────────────────────────────────────────────
// Only a one-use link makes an account: an owner link (`owner` on the server's command line) makes an
// owner, an owner's invite makes anyone else; anyone signed in may add passkeys to their own account only.

template<typename H>
auto is_owner(H& h, std::string_view user_id) -> bool {
    return remembered(h, session_cache().owners(), user_id, [&] {
        return h.template scalar<long long>("SELECT owner FROM durin_users WHERE user_id = ?", std::string(user_id)).value_or(0) != 0;
    });
}

struct Person {
    std::string user_id;
    std::string name;
    bool owner = false;
    long long created_at = 0;
    long long passkeys = 0;
};

// Everyone with an account, owners first.
template<typename H>
auto people(H& h) -> std::vector<Person> {
    std::vector<Person> out;
    for (auto& [id, name, owner, created, keys] : h.template query_as<std::string, std::string, long long, long long, long long>(
             "SELECT u.user_id, u.name, u.owner, u.created_at,"
             " (SELECT COUNT(*) FROM auth_passkeys k WHERE k.user_id = u.user_id)"
             " FROM durin_users u ORDER BY u.owner DESC, u.name")) {
        out.push_back({std::move(id), std::move(name), owner != 0, created, keys});
    }
    return out;
}

// Delete an account with its passkeys, sessions, codes and invites. Owners are only removed when
// `allow_owner` is true (CLI), and never if they are the last remaining owner.
template<typename H>
auto remove_person(H& h, std::string_view user_id, bool allow_owner = false, long long t = now()) -> bool {
    if (user_id.empty()) return false;
    {
        web::auth::detail::Tx<H> tx(h);
        if (name_of(h, user_id).empty()) return false;
        if (is_owner(h, user_id) && (!allow_owner || owner_count(h) <= 1)) return false;
        sign_out_everywhere(h, user_id, t);
        h.exec("DELETE FROM durin_invites WHERE created_by = ?", std::string(user_id));
        h.exec("DELETE FROM durin_sessions WHERE user_id = ?", std::string(user_id));
        h.exec("DELETE FROM durin_users WHERE user_id = ?", std::string(user_id));
        tx.commit();
    }
    return web::auth::delete_user(h, user_id);
}

enum class Link : std::uint8_t { member, owner };

template<typename H>
auto mint_link(H& h, Link kind, std::optional<std::string> by, long long lifetime, long long t, std::string_view apps = {}) -> std::string {
    h.exec("DELETE FROM durin_invites WHERE expires_at < ?", t);
    const auto code = random_token();
    h.exec("INSERT INTO durin_invites (id, code_hash, created_by, owner, created_at, expires_at, apps) VALUES (?, ?, ?, ?, ?, ?, ?)",
           random_id(), hash(code), by, kind == Link::owner ? 1 : 0, t, t + lifetime, std::string(apps));
    return code;
}

// A one-use code that makes an owner. Only the server's command line calls this. A new one replaces
// the last, so there is never more than one open.
template<typename H>
auto mint_owner_link(H& h, const Settings& s = settings(), long long t = now()) -> std::string {
    h.exec("DELETE FROM durin_invites WHERE owner = 1");
    return mint_link(h, Link::owner, std::nullopt, s.owner_link_seconds, t);
}


// A one-use link code for one new account, who may use `apps` (app keys). Only its hash is stored.
template<typename H>
auto mint_invite(H& h, std::string_view by, const Settings& s = settings(), long long t = now(), const std::vector<std::string>& apps = {})
    -> std::string {
    std::string list;
    for (const auto& a : apps) {
        const auto k = clean_app_key(a);
        if (k.empty()) continue;
        if (!list.empty()) list += ',';
        list += k;
    }
    return mint_link(h, Link::member, std::string(by), s.invite_seconds, t, list);
}

template<typename H>
auto invite_ok(H& h, std::string_view code, long long t = now()) -> bool {
    if (code.empty() || code.size() > 128) return false;
    return h.template scalar<long long>("SELECT COUNT(*) FROM durin_invites WHERE code_hash = ? AND expires_at > ?", hash(code), t)
               .value_or(0) > 0;
}

// Whether a live link makes an owner (for the page's wording).
template<typename H>
auto is_owner_link(H& h, std::string_view code, long long t = now()) -> bool {
    return h.template scalar<long long>("SELECT COUNT(*) FROM durin_invites WHERE code_hash = ? AND owner = 1 AND expires_at > ?", hash(code), t)
               .value_or(0) > 0;
}

// Spend a link: what account it makes, or nothing if it was used, cancelled or has expired.
struct Taken {
    Link link = Link::member;
    std::string apps;
};

template<typename H>
auto take_invite(H& h, std::string_view code, long long t = now()) -> std::optional<Taken> {
    if (code.empty() || code.size() > 128) return std::nullopt;
    auto rows = h.template query_as<std::string, long long, std::string>(
        "DELETE FROM durin_invites WHERE code_hash = ? AND expires_at > ? RETURNING id, owner, apps", hash(code), t);
    if (rows.empty()) return std::nullopt;
    return Taken{std::get<1>(rows.front()) != 0 ? Link::owner : Link::member, std::move(std::get<2>(rows.front()))};
}

enum class Claim : std::uint8_t { made, name_taken, invite_bad };

// Spend a link and create the account, or leave the link untouched. A taken name rolls the spend back.
template<typename H>
auto claim_account(H& h, std::string_view code, std::string_view user_id, std::string_view name, long long t = now())
    -> std::pair<Claim, std::optional<Link>> {
    web::auth::detail::Tx<H> tx(h);
    if (name_taken(h, name)) return {Claim::name_taken, std::nullopt};
    const auto taken = take_invite(h, code, t);
    if (!taken || !add_user(h, user_id, name, taken->link == Link::owner, t)) {
        return {taken ? Claim::name_taken : Claim::invite_bad, std::nullopt};
    }
    for (const auto part : std::views::split(std::string_view(taken->apps), ',')) {
        if (const std::string_view app(part.begin(), part.end()); !app.empty()) grant(h, user_id, app);
    }
    tx.commit();
    return {Claim::made, taken->link};
}

// claim_account for a user the passkey step has just made. Unless the account is made, that user goes
// again, passkey and all, also when the database refuses (it is held, or full) and this throws: the same
// device can then try again with the same link. If even that fails, sign_in's sweep removes it later.
template<typename H>
auto claim_or_undo(H& h, std::string_view code, std::string_view user_id, std::string_view name, long long t = now())
    -> std::pair<Claim, std::optional<Link>> {
    try {
        auto claimed = claim_account(h, code, user_id, name, t);
        if (claimed.first != Claim::made) web::auth::delete_user(h, user_id);
        return claimed;
    } catch (...) {
        try {
            web::auth::delete_user(h, user_id);
        } catch (...) { // NOLINT(bugprone-empty-catch): the first error is the one to report
        }
        throw;
    }
}

struct Invite {
    std::string id;
    std::string by;
    std::string apps;
    long long created_at = 0;
    long long expires_at = 0;
};

template<typename H>
auto open_invites(H& h, long long t = now()) -> std::vector<Invite> {
    std::vector<Invite> out;
    for (auto& [id, by, apps, created, expires] : h.template query_as<std::string, std::string, std::string, long long, long long>(
             "SELECT i.id, COALESCE(u.name, ''), i.apps, i.created_at, i.expires_at FROM durin_invites i"
             " LEFT JOIN durin_users u ON u.user_id = i.created_by WHERE i.owner = 0 AND i.expires_at > ? ORDER BY i.created_at DESC",
             t)) {
        out.push_back({std::move(id), std::move(by), std::move(apps), created, expires});
    }
    return out;
}

template<typename H>
auto revoke_invite(H& h, std::string_view id) -> void {
    h.exec("DELETE FROM durin_invites WHERE id = ?", std::string(id));
}

// ── HTTP helpers ─────────────────────────────────────────────────────────────

// On every response: no caching (but the app pages' sign-in script, which sets its own), no framing, no
// referrer (sign-in addresses and invite links carry secrets in the query string), no sniffing, and
// scripts only from this host.
inline auto secure_headers(web::Response& resp) -> void {
    auto& h = resp.headers.data;
    if (!h.contains("Cache-Control")) h["Cache-Control"] = "no-store"; // only /.durin/signin.js sets its own
    h["Referrer-Policy"] = "no-referrer";
    h["X-Content-Type-Options"] = "nosniff";
    h["X-Frame-Options"] = "DENY";
    h["Content-Security-Policy"] =
        "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";
}

// The signed-in user at the auth host, from the request's cookie.
template<typename H>
auto auth_session(H& h, const web::Request& req) -> std::optional<Who> {
    if (request_host(req) != settings().auth_host) return std::nullopt;
    auto who = check(h, req.cookies.get(cookie_name), settings().auth_host);
    if (who && who->session_id != who->parent_id) return std::nullopt;
    return who;
}

// The signed-in user at the auth host, if they are an owner.
template<typename H>
auto owner_session(H& h, const web::Request& req) -> std::optional<Who> {
    auto who = auth_session(h, req);
    if (!who || !is_owner(h, who->user_id)) return std::nullopt;
    return who;
}

// Whether a POST to `host` came from a page on that host. /.durin/* on an app host takes no CSRF token
// (Durin plants no cookie there), so the browser's own word decides: Sec-Fetch-Site when it sends one,
// else Origin, else Referer. None of them, or "Origin: null": refused.
inline auto same_site_post(const web::Request& req, std::string_view host) -> bool {
    if (const auto site = req.headers.get("sec-fetch-site"); !site.empty()) {
        return site == "same-origin";
    }
    auto on_host = [&](std::string_view url) {
        constexpr std::string_view https = "https://";
        if (!url.starts_with(https)) {
            return false;
        }
        url.remove_prefix(https.size());
        const auto authority = url.substr(0, url.find_first_of("/?#"));
        return !authority.contains('@') && lower(strip_port(authority)) == host;
    };
    if (const auto origin = req.headers.get("origin"); !origin.empty()) {
        return on_host(origin);
    }
    return on_host(req.headers.get("referer"));
}

// An app's name on the sign-in pages: from DURIN_APP_NAMES, by the whole host, then by its first label;
// else the first label as it is ("video.example.com" is "video").
inline auto app_name(std::string_view host, const Settings& s = settings()) -> std::string {
    const auto label = host.substr(0, host.find('.'));
    for (const std::string_view key : {host, label}) {
        for (const auto& [k, name] : s.app_names) {
            if (k == key) {
                return name;
            }
        }
    }
    return std::string(label);
}

// Whether a request to /.durin/start is the browser opening it (a link, a redirect), so it may begin a
// sign-in. A script's fetch or beacon that a signed-out app sent here (forward auth redirects any
// signed-out request) must not: a new nonce cookie would replace the one the sign-in under way is
// bound to, and its code would then be refused, costing another round and another Continue. Nor
// may a prefetch. A browser that sends no Sec-Fetch-Mode is taken at its word.
inline auto opens_sign_in(const web::Request& req) -> bool {
    const auto mode = req.headers.get_view("sec-fetch-mode");
    if (!mode.empty() && mode != "navigate") {
        return false;
    }
    return !req.headers.get_view("sec-purpose").contains("prefetch") &&
           !req.headers.get_view("purpose").contains("prefetch");
}

// For /.durin/start and /.durin/callback, together: 60 at once per visitor (a browser reopening a window
// full of apps), then one a second. What start turns away unread (opens_sign_in) is not counted: a
// signed-out page's images and polling must not use up its visitor's sign-in. Guards run outside the
// global middleware, hence the headers here.
inline auto handoff_guards() -> std::vector<web::Middleware> {
    static const auto limit = web::rate_limit::Limiter::make({.burst = 60, .per_second = 1, .max_keys = 100'000});
    return {[](const web::Request&, const web::Next& next) -> web::Response {
                auto resp = next();
                secure_headers(resp);
                return resp;
            },
            web::rate_limit::by_key(limit, [](const web::Request& req) -> std::string {
                if (req.path.path == "/.durin/start" && !opens_sign_in(req)) return {}; // no key: not limited
                auto ip = web::rate_limit::client_ip(req);
                return ip.empty() ? std::string("unknown") : ip;
            })};
}

// The nonce a sign-in from this browser is bound to: the one it already holds, if any, so that a
// second start (another tab, a double click) leaves the first sign-in's code good; else a new one.
// The callback clears it once spent.
inline auto start_nonce(std::string_view held) -> std::string {
    const bool ours =
        held.size() == 43 && std::ranges::all_of(held, [](char c) {
            return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
        });
    return ours ? std::string(held) : random_token();
}

// Where "Use another account" lands after signing out at the auth host: the sign-in page for the same
// app and the same browser (`rd` and `n` as the app host sent them), or nothing if they are not valid.
inline auto sign_in_again(std::string_view rd, std::string_view nonce_hash) -> std::optional<std::string> {
    if (!parse_target(rd) || !is_nonce_hash(nonce_hash)) {
        return std::nullopt;
    }
    return "/?rd=" + sanitize::url_encode(rd) + "&n=" + std::string(nonce_hash);
}

inline auto set_cookie(web::Response& resp, const std::string& token, bool remember, long long max_age) -> void {
    resp.cookies.data[std::string(cookie_name)] = token;
    if (remember) resp.keep_cookies_for(std::chrono::seconds(max_age));
}

inline auto auth_url(std::string_view path_and_query = "/") -> std::string {
    return "https://" + settings().auth_host + std::string(path_and_query);
}

// The code stays in the fragment, so a proxy access log does not record it.
inline auto invite_url(std::string_view code) -> std::string {
    return auth_url(std::string("/#invite=") + std::string(code));
}

// Where a visitor with no session goes first: the app host's own /.durin/start, which plants a nonce
// cookie and then sends the browser on to sign in. `path` is the path and query they asked for.
inline auto start_url(std::string_view host, std::string_view path) -> std::string {
    constexpr std::string_view scheme = "https://";
    constexpr std::string_view start = "/.durin/start?rd=";
    const auto rd = sanitize::url_encode(path);
    std::string out;
    out.reserve(scheme.size() + host.size() + start.size() + rd.size());
    out.append(scheme).append(host).append(start).append(rd);
    return out;
}

// Forward auth. A live session cookie for the original host: 200 with the user header. Otherwise the
// start address (carrying the original path, so sign-in can come back to it), as a 302 or, for
// proxies that only take 2xx/401/403 (nginx auth_request), as a 401 carrying Location.
// `session` answers who a cookie names at a host.
// App hosts a signed-out visitor has asked for, so far in this process: the first sight of each is
// written to durin_app_hosts, so an app's landing page can ask for a passkey from its first visit on.
// Bounded, so made-up host names cannot grow the list, or the writes, without end.
class AppHostsSeen {
public:
    // Whether to write `host` down now.
    auto first_sight(const std::string& host, long long t = now()) -> bool {
        const std::scoped_lock lock(mutex_);
        if (t < not_before_ || seen_.size() >= max_hosts || seen_.contains(host)) return false;
        seen_.insert(host);
        return true;
    }
    // The write failed: try again on a later visit, but not for a minute. A held database makes each try
    // wait for seconds, which must not happen to every signed-out request.
    auto failed(const std::string& host, long long t = now()) -> void {
        const std::scoped_lock lock(mutex_);
        seen_.erase(host);
        not_before_ = t + 60;
    }
    auto clear() -> void { // for tests
        const std::scoped_lock lock(mutex_);
        seen_.clear();
        not_before_ = 0;
    }

private:
    static constexpr std::size_t max_hosts = 256;
    std::mutex mutex_;
    std::unordered_set<std::string> seen_;
    long long not_before_ = 0;
};

inline auto app_hosts_seen() -> AppHostsSeen& {
    static AppHostsSeen seen;
    return seen;
}

// Whether a check for `asked` can have come from the proxy. A check carries that host, or Durin's own
// address, as its Host. Another app's host, or the auth host, means a visitor opened the check address
// through the proxy's /.durin/ rule and named `asked` in a header of their own.
inline auto from_proxy(const web::Request& req, std::string_view asked, const Settings& s = settings()) -> bool {
    const auto host = request_host(req);
    return host == asked || (host != s.auth_host && !is_app_host(host, s));
}

// `signed_out` hears of each app host a visitor without a session asked for.
template<typename Session, typename SignedOut = void (*)(const std::string&)>
auto answer(const web::Request& req, bool redirect, const Session& session, const SignedOut& signed_out = [](const std::string&) {})
    -> web::Response {
    const auto o = redirect ? original_forwarded(req) : original_url(req);
    if (!is_app_host(o.host)) {
        return web::Response{.body = "not a gated host", .content_type = "text/plain", .status = web::status::forbidden};
    }
    if (std::optional<std::string> name = session(req.cookies.get_view(cookie_name), o.host)) {
        web::Response ok{.body = "", .content_type = "text/plain"};
        ok.headers.data[settings().user_header] = std::move(*name);
        return ok;
    }
    signed_out(o.host);
    const auto to = start_url(o.host, is_local_path(o.path) ? o.path : std::string_view("/"));
    if (redirect) return web::redirect(to, web::status::found);
    web::Response no{.body = "sign in", .content_type = "text/plain", .status = web::status::unauthorized};
    no.headers.data["Location"] = to;
    return no;
}

// On one write handle.
template<typename H>
auto verify(H& h, const web::Request& req, bool redirect) -> web::Response {
    return answer(req, redirect, [&](std::string_view token, const std::string& host) -> std::optional<std::string> {
        auto who = check(h, token, host);
        if (!who) return std::nullopt;
        return std::move(who->name);
    });
}


// For the routes: `reader()` and `writer()` hand out a read and a write handle on the database
// `cache` serves. The session is read on a read handle, so forward-auth requests run side by side;
// the one writer is taken only when the sign-in's idle clock is due a write, after the read handle
// is back in the pool (never hold both).
template<typename Reader, typename Writer>
auto forward_auth(const web::Request& req, bool redirect, const Reader& reader, const Writer& writer, SessionCache& cache = session_cache())
    -> web::Response {
    return answer(req, redirect, [&](std::string_view token, const std::string& host) -> std::optional<std::string> {
        if (!token_ok(token)) return std::nullopt;
        const long long t = now();
        SessionCache::Row row;
        if (auto known = [&] { const auto at = cache.stamp(); return at ? cache.get(token, *at) : std::nullopt; }()) {
            row = std::move(*known);
        } else {
            auto h = reader();
            row = cached_row(h, token, cache);
        }
        if (!row || !admits(*row, host, settings(), t)) return std::nullopt;
        if (t - row->last_seen >= settings().touch_seconds) {
            auto w = writer();
            touch(w, row->parent, t);
        }
        return row->name;
    },
                  [&](const std::string& host) {
                      if (!from_proxy(req, host) || !app_hosts_seen().first_sight(host)) return;
                      try {
                          auto w = writer();
                          note_asked_host(w, host);
                      } catch (const std::exception& e) { // only the passkey list misses it; the visitor goes on
                          app_hosts_seen().failed(host);
                          web::log::warn("durin: could not note app host {}: {}", host, e.what());
                      }
                  });
}

// ── passkey sign-in on an app's own page ─────────────────────────────────────
//
// An app's landing page can ask for the passkey itself (/.durin/signin.js), with no trip to the auth
// host: passkeys keep the auth host as their RP ID, and the auth host lists the app origins that may
// use it at /.well-known/webauthn (WebAuthn related origins). A browser without that support, or an
// app host past the browser's limit, takes the auth host's sign-in page as before.

// What a browser counts toward its limit of related sites: hosts under a domain with a dot share one
// (the domain is taken to be a registrable name); under a single-label domain each host is its own.
inline auto site_key(std::string_view host, const Settings& s = settings()) -> std::string {
    std::string_view best;
    for (const auto& d : s.domains) {
        if (under(host, d) && d.size() > best.size()) best = d;
    }
    if (best.contains('.')) return std::string(best);
    return std::string(host);
}

// Browsers honour the related origins of at most five sites, in the order listed; the rest are left
// to the auth host's sign-in page.
inline constexpr std::size_t max_related_sites = 5;

// The app origins that may ask for the auth host's passkeys, for /.well-known/webauthn. First the hosts
// someone has signed in to and DURIN_CERT_HOSTS, then those only asked for, which a stranger can make up:
// they get what room is left. Within each: the auth host's own domain, then other domains with a dot,
// then single-label ones (each of those hosts is a site of its own), so as many hosts as possible fit.
template<typename H>
auto related_origins(H& h, const Settings& s = settings()) -> std::vector<std::string> {
    struct Listed {
        int asked_only;
        int rank;
        std::string host;
        auto operator<=>(const Listed&) const = default;
    };
    std::vector<Listed> hosts;
    const auto add = [&](std::string host, bool used) {
        if (!is_app_host(host, s)) return;
        const auto key = site_key(host, s);
        const int rank = !s.domains.empty() && key == s.domains.front() ? 0 : key.contains('.') && key != host ? 1 : 2;
        hosts.push_back({used ? 0 : 1, rank, std::move(host)});
    };
    for (auto& [host, used] : h.template query_as<std::string, long long>("SELECT host, used FROM durin_app_hosts")) {
        add(std::move(host), used != 0);
    }
    for (const auto& host : s.cert_hosts) add(host, true);
    std::ranges::sort(hosts);
    std::vector<std::string> sites;
    std::vector<std::string> out;
    for (const auto& [asked_only, rank, host] : hosts) {
        const auto origin = "https://" + host;
        if (std::ranges::find(out, origin) != out.end()) continue;
        const auto key = site_key(host, s);
        if (std::ranges::find(sites, key) == sites.end()) {
            if (sites.size() >= max_related_sites) continue;
            sites.push_back(key);
        }
        out.push_back(origin);
    }
    return out;
}

// Check a passkey answer given on the page of app host `host`: the challenge must be one this server
// issued and unspent, the browser must say the page was https://<host>, the RP ID the auth host, and
// the signature and counter must check out, as at the auth host (Revet's webauthn::verify_assertion).
// The challenge is spent either way.
template<typename H>
auto finish_app_login(H& h, std::string_view host, std::string_view challenge_id, std::string_view credential_id_b64,
                      std::string_view client_data_json_b64, std::string_view authenticator_data_b64,
                      std::string_view signature_b64, std::string_view user_handle_b64 = {}, const Settings& s = settings(),
                      long long t = now()) -> std::expected<web::auth::passkeys::LoggedIn, web::auth::passkeys::Failure> {
    namespace pk = web::auth::passkeys;
    using Kind = pk::Failure::Kind;
    const auto fail = [](Kind k, std::optional<web::webauthn::Error> d = std::nullopt) {
        return std::unexpected(pk::Failure{.kind = k, .detail = d});
    };
    if (!is_app_host(host, s) || pk::detail::too_big(client_data_json_b64, pk::detail::k_max_client_data) ||
        pk::detail::too_big(authenticator_data_b64, pk::detail::k_max_authenticator_data) ||
        pk::detail::too_big(signature_b64, pk::detail::k_max_signature) || user_handle_b64.size() > 256 ||
        credential_id_b64.empty() || credential_id_b64.size() > 1400) {
        return fail(Kind::bad_request);
    }
    const auto cdj = web::webauthn::base64url_decode(client_data_json_b64);
    const auto ad = web::webauthn::base64url_decode(authenticator_data_b64);
    const auto sig = web::webauthn::base64url_decode(signature_b64);
    if (!cdj || !ad || !sig || cdj->empty() || ad->empty() || sig->empty()) return fail(Kind::bad_request);
    std::optional<std::string> handle;
    if (!user_handle_b64.empty()) {
        handle = web::webauthn::base64url_decode(user_handle_b64);
        if (!handle) return fail(Kind::bad_request);
    }

    web::auth::detail::Tx<H> tx(h);
    const auto ch = pk::detail::consume_challenge(h, challenge_id, t);
    if (!ch || ch->purpose != pk::detail::k_login) {
        tx.commit();
        return fail(Kind::challenge_invalid);
    }
    const auto rows = h.template query_as<std::string, std::string, long long>(
        "SELECT user_id, public_key, sign_count FROM auth_passkeys WHERE credential_id = ?", std::string(credential_id_b64));
    if (rows.empty()) {
        tx.commit();
        return fail(Kind::unknown_credential);
    }
    const auto& [user_id, public_key_b64, stored_count] = rows.front();
    if (handle && *handle != user_id) {
        tx.commit();
        return fail(Kind::user_mismatch);
    }
    const auto public_key = web::webauthn::base64url_decode(public_key_b64);
    if (!public_key) throw std::runtime_error("durin: stored passkey public key is corrupt");

    const web::webauthn::Config rp{.rp_id = s.auth_host,
                                   .origins = {"https://" + std::string(host)},
                                   .require_user_verification = pk::config().rp.require_user_verification};
    const auto verified =
        web::webauthn::verify_assertion(rp, ch->challenge, *public_key, static_cast<std::uint32_t>(stored_count), *cdj, *ad, *sig);
    if (!verified) {
        tx.commit();
        return fail(Kind::verification_failed, verified.error());
    }
    // Compare-and-swap on the counter, as the framework does, so two sign-ins racing on one passkey cannot both pass.
    const auto won = h.template scalar<std::string>(
        "UPDATE auth_passkeys SET sign_count = ?, backup_state = ?, last_used_at = ? WHERE credential_id = ? AND sign_count = ?"
        " RETURNING credential_id",
        static_cast<long long>(verified->sign_count), verified->backup_state ? 1 : 0, t, std::string(credential_id_b64),
        stored_count);
    if (!won) {
        tx.commit();
        return fail(Kind::verification_failed, web::webauthn::Error::sign_count_regressed);
    }
    tx.commit();
    return pk::LoggedIn{user_id, std::string(credential_id_b64)};
}

// After a passkey check on an app's page: a sign-in (with no cookie at the auth host) and this app's
// session under it, as the callback would open. Signing out everywhere at the auth host ends it too.
template<typename H>
auto sign_in_app(H& h, std::string_view user_id, std::string_view host, bool remember, const Settings& s = settings(), long long t = now())
    -> Redeemed {
    web::auth::detail::Tx<H> tx(h);
    const auto parent = sign_in(h, user_id, remember, s, t);
    const auto id = random_id();
    const auto token = random_token();
    const long long expires = t + (remember ? s.remember_seconds : s.max_seconds);
    h.exec("INSERT INTO durin_sessions (id, token_hash, user_id, host, parent_id, remember, created_at, last_seen_at, expires_at)"
           " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
           id, hash(token), std::string(user_id), std::string(host), parent.session_id, remember ? 1 : 0, t, t, expires);
    note_app_host(h, host, t);
    tx.commit();
    return Redeemed{{token, id}, remember, expires};
}

} // namespace durin
