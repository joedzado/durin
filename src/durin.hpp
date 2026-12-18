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
#include <charconv>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <mutex>
#include <optional>
#include <ranges>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <sodium.h>

#include <revet/auth/users.hpp>
#include <revet/crypto.hpp>
#include <revet/db/sqlite.hpp>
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

// ── schema ───────────────────────────────────────────────────────────────────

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

// How people see a name: "mary-ann" is "Mary-Ann". The stored name, which apps get, stays lower case.
inline auto shown_name(std::string_view n) -> std::string {
    std::string out(n);
    bool start = true;
    for (char& c : out) {
        if (start) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
        start = c == '-' || c == '.' || c == '_';
    }
    return out;
}

template<typename H>
auto add_user(H& h, std::string_view user_id, std::string_view name, bool owner, long long t = now()) -> bool {
    if (name_taken(h, name)) return false;
    h.exec("INSERT INTO durin_users (user_id, name, owner, created_at) VALUES (?, ?, ?, ?)", std::string(user_id), std::string(name),
           owner ? 1 : 0, t);
    return true;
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
};

template<typename H>
auto session_row(H& h, const std::string& token_hash) -> std::optional<SessionRow> {
    // One statement: each is its own read transaction, and taking and dropping SQLite's shared lock is
    // most of the cost of a point read.
    auto rows = h.template query_as<std::string, std::string, std::string, std::string, long long, long long, long long,
                                    std::optional<long long>, std::optional<long long>, long long, std::string>(
        "SELECT s.id, s.user_id, s.host, p.id, p.remember, p.last_seen_at, p.expires_at, p.revoked_at, s.revoked_at, s.expires_at,"
        " COALESCE(u.name, '')"
        " FROM durin_sessions s JOIN durin_sessions p ON p.id = COALESCE(s.parent_id, s.id)"
        " LEFT JOIN durin_users u ON u.user_id = s.user_id"
        " WHERE s.token_hash = ? AND p.parent_id IS NULL",
        token_hash);
    if (rows.empty()) return std::nullopt;
    auto& [sid, user_id, row_host, parent, remember, last_seen, expires, p_revoked, s_revoked, s_expires, name] = rows.front();
    return SessionRow{.sid = std::move(sid),
                      .user_id = std::move(user_id),
                      .host = std::move(row_host),
                      .parent = std::move(parent),
                      .name = std::move(name),
                      .remember = remember,
                      .last_seen = last_seen,
                      .expires = expires,
                      .s_expires = s_expires,
                      .revoked = p_revoked.has_value() || s_revoked.has_value()};
}

// Whether a session row lets its cookie in at `host` at time `t`.
inline auto admits(const SessionRow& r, std::string_view host, const Settings& s, long long t) -> bool {
    if (r.host != host || r.revoked || t >= r.expires || t >= r.s_expires) return false;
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
// that holds the nonce whose hash is `nonce_hash`.
template<typename H>
auto mint_code(H& h, std::string_view parent_id, std::string_view host, std::string_view nonce_hash, const Settings& s = settings(),
               long long t = now()) -> std::string {
    const auto code = random_token();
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
auto mint_link(H& h, Link kind, std::optional<std::string> by, long long lifetime, long long t) -> std::string {
    h.exec("DELETE FROM durin_invites WHERE expires_at < ?", t);
    const auto code = random_token();
    h.exec("INSERT INTO durin_invites (id, code_hash, created_by, owner, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)", random_id(),
           hash(code), by, kind == Link::owner ? 1 : 0, t, t + lifetime);
    return code;
}

// A one-use code that makes an owner. Only the server's command line calls this. A new one replaces
// the last, so there is never more than one open.
template<typename H>
auto mint_owner_link(H& h, const Settings& s = settings(), long long t = now()) -> std::string {
    h.exec("DELETE FROM durin_invites WHERE owner = 1");
    return mint_link(h, Link::owner, std::nullopt, s.owner_link_seconds, t);
}


// A one-use link code for one new account. Only its hash is stored.
template<typename H>
auto mint_invite(H& h, std::string_view by, const Settings& s = settings(), long long t = now()) -> std::string {
    return mint_link(h, Link::member, std::string(by), s.invite_seconds, t);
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
template<typename H>
auto take_invite(H& h, std::string_view code, long long t = now()) -> std::optional<Link> {
    if (code.empty() || code.size() > 128) return std::nullopt;
    const auto rows = h.template query_as<std::string, long long>(
        "DELETE FROM durin_invites WHERE code_hash = ? AND expires_at > ? RETURNING id, owner", hash(code), t);
    if (rows.empty()) return std::nullopt;
    return std::get<1>(rows.front()) != 0 ? Link::owner : Link::member;
}

enum class Claim : std::uint8_t { made, name_taken, invite_bad };

// Spend a link and create the account, or leave the link untouched. A taken name rolls the spend back.
template<typename H>
auto claim_account(H& h, std::string_view code, std::string_view user_id, std::string_view name, long long t = now())
    -> std::pair<Claim, std::optional<Link>> {
    web::auth::detail::Tx<H> tx(h);
    if (name_taken(h, name)) return {Claim::name_taken, std::nullopt};
    const auto link = take_invite(h, code, t);
    if (!link || !add_user(h, user_id, name, *link == Link::owner, t)) {
        return {link ? Claim::name_taken : Claim::invite_bad, std::nullopt};
    }
    tx.commit();
    return {Claim::made, link};
}

struct Invite {
    std::string id;
    std::string by;
    long long created_at = 0;
    long long expires_at = 0;
};

template<typename H>
auto open_invites(H& h, long long t = now()) -> std::vector<Invite> {
    std::vector<Invite> out;
    for (auto& [id, by, created, expires] : h.template query_as<std::string, std::string, long long, long long>(
             "SELECT i.id, COALESCE(u.name, ''), i.created_at, i.expires_at FROM durin_invites i"
             " LEFT JOIN durin_users u ON u.user_id = i.created_by WHERE i.owner = 0 AND i.expires_at > ? ORDER BY i.created_at DESC",
             t)) {
        out.push_back({std::move(id), std::move(by), created, expires});
    }
    return out;
}

template<typename H>
auto revoke_invite(H& h, std::string_view id) -> void {
    h.exec("DELETE FROM durin_invites WHERE id = ?", std::string(id));
}

// ── HTTP helpers ─────────────────────────────────────────────────────────────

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
template<typename Session>
auto answer(const web::Request& req, bool redirect, const Session& session) -> web::Response {
    const auto o = redirect ? original_forwarded(req) : original_url(req);
    if (!is_app_host(o.host)) {
        return web::Response{.body = "not a gated host", .content_type = "text/plain", .status = web::status::forbidden};
    }
    if (std::optional<std::string> name = session(req.cookies.get_view(cookie_name), o.host)) {
        web::Response ok{.body = "", .content_type = "text/plain"};
        ok.headers.data[settings().user_header] = std::move(*name);
        return ok;
    }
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
    });
}

} // namespace durin
