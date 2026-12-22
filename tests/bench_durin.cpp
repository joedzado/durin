// Benchmarks and the route-level parity proof for Durin's core: forward auth, the sign-in handoff,
// on-demand TLS checks and sign-in. The route files are compiled in as the generated routes.cpp does,
// so a request goes through the same code as in the server, database handle and all.
//
//   build/bench_durin                      the parity proof (also runs under ctest)
//   build/bench_durin bench_verify_hit     one benchmark; prints "<name> ns/op: <n>"
//   DURIN_GOLDEN_WRITE=1 build/bench_durin rewrite tests/golden/durin_routes.txt
//
// Everything runs in a throwaway directory, so data/durin.db here is never the real one.
#include <atomic>
#include <catch2/catch_test_macros.hpp>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <format>
#include <map>
#include <memory>
#include <optional>
#include <fstream>
#include <sstream>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <vector>

#include <revet/auth/passkeys.hpp>
#include <revet/auth/tokens.hpp>
#include <revet/auth/users.hpp>
#include <revet/sanitize.hpp>
#include <revet/web.hpp>

#include "durin.hpp"
#include "resources.hpp"

namespace {

std::string g_dir; // NOLINT: the throwaway working directory, removed at exit

// Before anything reads the environment or opens data/durin.db.
[[maybe_unused]] const int ready = [] {
    setenv("DURIN_AUTH_HOST", "auth.example.test", 1);
    setenv("DURIN_DOMAINS", "lab, other.test", 1);
    unsetenv("DURIN_CERT_HOSTS");
    unsetenv("DURIN_USER_HEADER");
    unsetenv("DURIN_IDLE_SECONDS");
    unsetenv("DURIN_MAX_SECONDS");
    unsetenv("DURIN_REMEMBER_SECONDS");
    char dir[] = "/tmp/durin_bench_XXXXXX";
    if (mkdtemp(dir) == nullptr || chdir(dir) != 0 || mkdir("data", 0700) != 0) {
        std::fputs("bench_durin: no throwaway directory\n", stderr);
        std::_Exit(2);
    }
    g_dir = dir;
    std::atexit([] {
        std::error_code ec;
        std::filesystem::remove_all(g_dir, ec);
    });
    return 0;
}();

} // namespace

// The routes, each in its own namespace as in the generated routes.cpp.
namespace route_verify {
#include "../app/routes/.durin/verify.cpp"
} // namespace route_verify
namespace route_auth_request {
#include "../app/routes/.durin/auth-request.cpp"
} // namespace route_auth_request
namespace route_start {
#include "../app/routes/.durin/start.cpp"
} // namespace route_start
namespace route_callback {
#include "../app/routes/.durin/callback.cpp"
} // namespace route_callback
namespace route_ask {
#include "../app/routes/.durin/ask.cpp"
} // namespace route_ask
namespace route_logout {
#include "../app/routes/.durin/logout.cpp"
} // namespace route_logout
[[maybe_unused]] const auto start_guards = &route_start::route_guards; // run by the server, not here
[[maybe_unused]] const auto callback_guards = &route_callback::route_guards;

namespace {

using W = db::sqlite::Handle<db::Write>;

auto wdb() -> W {
    static const bool made = [] {
        auto h = resources::main_db<db::Write>();
        web::auth::create_schema(h);
        web::auth::tokens::create_schema(h);
        web::auth::passkeys::create_schema(h);
        durin::create_schema(h);
        return true;
    }();
    (void)made;
    return resources::main_db<db::Write>();
}

// ── requests ─────────────────────────────────────────────────────────────────

// As Caddy, Traefik or Envoy forwards a request to /.durin/verify.
auto proxied(std::string_view host, std::string_view uri, std::string_view token = "") -> web::Request {
    web::Request req;
    req.peer_ip = "127.0.0.1";
    req.headers.data["host"] = "127.0.0.1:3130";
    req.headers.data["x-forwarded-host"] = std::string(host);
    req.headers.data["x-forwarded-uri"] = std::string(uri);
    if (!token.empty()) req.cookies.data[std::string(durin::cookie_name)] = std::string(token);
    return req;
}

// As nginx's auth_request sends it to /.durin/auth-request.
auto asked_url(std::string_view url, std::string_view token = "") -> web::Request {
    web::Request req;
    req.peer_ip = "127.0.0.1";
    req.headers.data["host"] = "127.0.0.1:3130";
    req.headers.data["x-original-url"] = std::string(url);
    if (!token.empty()) req.cookies.data[std::string(durin::cookie_name)] = std::string(token);
    return req;
}

// A browser's own request to a host, passed through by the proxy.
auto direct(std::string_view host) -> web::Request {
    web::Request req;
    req.peer_ip = "127.0.0.1";
    req.headers.data["host"] = std::string(host);
    return req;
}

// ── a populated database ─────────────────────────────────────────────────────

struct SignIn {
    std::string user_id;
    std::string token;
    std::string id;
};

struct AppSession {
    std::string host;
    std::string token;
    std::string parent;
};

struct World {
    std::vector<SignIn> signins;
    std::vector<AppSession> apps;
};

const std::vector<std::string> k_hosts = {"app.example.test",  "mail.example.test", "git.example.test", "media.example.test",
                                          "notes.example.test", "home.example.test", "photos.lab",       "files.other.test"};
const std::vector<std::string> k_paths = {"/", "/api/items?page=2&sort=name", "/assets/app.4d2d535bff.css", "/photos/2026/12/IMG_0042.jpg"};

// One app session on `host` under the sign-in `parent`, made the way a browser gets one.
auto open_app(W& h, const std::string& parent, const std::string& host, long long t) -> std::string {
    const std::string nonce = "nonce-" + parent + "-" + host;
    const auto code = durin::mint_code(h, parent, host, durin::hash(nonce), durin::settings(), t);
    const auto got = durin::redeem_code(h, code, host, nonce, durin::settings(), t);
    if (!got) {
        std::fputs("bench_durin: could not open an app session\n", stderr);
        std::_Exit(2);
    }
    return got->started.token;
}

// `users` accounts, each signed in on `devices` browsers, each of which has opened every host.
auto build_world(int users, int devices, std::string_view prefix = "user") -> World {
    World w;
    auto h = wdb();
    const long long t = durin::now();
    for (int u = 0; u < users; ++u) {
        const std::string name = std::string(prefix) + std::to_string(u);
        const auto id = web::auth::find_or_create_user(h, "bench", name);
        if (!durin::add_user(h, id, name, u == 0, t)) std::_Exit(2);
        for (const auto& host : k_hosts) durin::grant(h, id, durin::app_key(host)); // invited to every app
        for (int d = 0; d < devices; ++d) {
            const auto s = durin::sign_in(h, id, d % 2 == 0, durin::settings(), t);
            w.signins.push_back({id, s.token, s.session_id});
            for (const auto& host : k_hosts) w.apps.push_back({host, open_app(h, s.session_id, host, t), s.session_id});
        }
    }
    return w;
}

// 50 people, 4 browsers each, 8 hosts each: 200 sign-ins and 1,600 app sessions.
auto bench_world() -> World {
    return build_world(50, 4);
}

// ── timing ───────────────────────────────────────────────────────────────────

auto bench_seconds() -> double {
    const char* v = std::getenv("DURIN_BENCH_SECONDS");
    return v != nullptr ? std::atof(v) : 0.3;
}

struct Timed {
    std::uint64_t ops = 0;
    double seconds = 0;
};

// Calls op(i) with i = first, first+1, ... for about `seconds`.
template<typename Op>
auto run_for(double seconds, std::uint64_t first, Op&& op) -> Timed {
    using clock = std::chrono::steady_clock;
    const auto start = clock::now();
    std::uint64_t n = 0;
    double elapsed = 0;
    do {
        for (int k = 0; k < 32; ++k) op(first + n++);
        elapsed = std::chrono::duration<double>(clock::now() - start).count();
    } while (elapsed < seconds);
    return {n, elapsed};
}

// One thread: warm up, then measure. op returns false when the answer is wrong.
template<typename Op>
void bench(const char* name, Op&& op) {
    std::uint64_t wrong = 0;
    auto counted = [&](std::uint64_t i) {
        if (!op(i)) ++wrong;
    };
    const auto warm = run_for(0.05, 0, counted);
    const auto r = run_for(bench_seconds(), warm.ops, counted);
    std::printf("%s ns/op: %.1f\n", name, r.seconds * 1e9 / static_cast<double>(r.ops));
    REQUIRE(wrong == 0);
}

// `threads` threads at once, as a page's burst of requests arrives. ns/op is wall time per answer.
template<typename Op>
void bench_threads(const char* name, int threads, Op&& op) {
    std::atomic<std::uint64_t> wrong{0};
    std::atomic<std::uint64_t> total{0};
    std::atomic<bool> go{false};
    (void)run_for(0.05, 0, [&](std::uint64_t i) { (void)op(i); });
    std::vector<std::thread> pool;
    const double seconds = bench_seconds();
    for (int t = 0; t < threads; ++t) {
        pool.emplace_back([&, t] {
            while (!go.load(std::memory_order_acquire)) std::this_thread::yield();
            std::uint64_t bad = 0;
            const auto r = run_for(seconds, static_cast<std::uint64_t>(t) * 7919, [&](std::uint64_t i) {
                if (!op(i)) ++bad;
            });
            total += r.ops;
            wrong += bad;
        });
    }
    const auto start = std::chrono::steady_clock::now();
    go.store(true, std::memory_order_release);
    for (auto& th : pool) th.join();
    const double elapsed = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
    std::printf("%s ns/op: %.1f\n", name, elapsed * 1e9 / static_cast<double>(total.load()));
    REQUIRE(wrong.load() == 0);
}

auto hit_requests(const World& w) -> std::vector<web::Request> {
    std::vector<web::Request> reqs;
    reqs.reserve(w.apps.size());
    for (std::size_t i = 0; i < w.apps.size(); ++i) reqs.push_back(proxied(w.apps[i].host, k_paths[i % k_paths.size()], w.apps[i].token));
    return reqs;
}

// ── the parity transcript ────────────────────────────────────────────────────

auto replace_all(std::string s, std::string_view what, std::string_view with) -> std::string {
    if (what.empty()) return s;
    for (auto at = s.find(what); at != std::string::npos; at = s.find(what, at + with.size())) s.replace(at, what.size(), with);
    return s;
}

// Everything a response says, on one line.
auto dump(const web::Response& r) -> std::string {
    std::string out = std::format("{} loc=[{}] type=[{}] body=[{}]", r.status.code, r.location, r.content_type, r.body);
    for (const auto& [k, v] : r.headers.data) out += std::format(" h:{}=[{}]", k, v);
    for (const auto& [k, v] : r.cookies.data) out += std::format(" c:{}=[{}]", k, v);
    if (r.cookie_max_age) out += " max_age=set";
    return out;
}

auto printable(std::string_view s) -> std::string {
    std::string out;
    for (const char c : s) {
        if (static_cast<unsigned char>(c) < 0x20 || c == 0x7f) {
            out += std::format("\\x{:02x}", static_cast<unsigned char>(c));
        } else {
            out += c;
        }
    }
    if (out.size() > 80) out = out.substr(0, 40) + std::format("...({} bytes)", s.size());
    return out;
}

auto golden_path() -> std::string {
    return (std::filesystem::path(__FILE__).parent_path() / "golden" / "durin_routes.txt").string();
}

} // namespace

TEST_CASE("routes answer exactly as recorded") {
    std::ostringstream out;
    std::unique_ptr<W> h(new W(wdb())); // NOLINT: a handle cannot move
    const long long t = durin::now();
    const auto& s = durin::settings();

    const auto alice = web::auth::find_or_create_user(*h, "golden", "alice");
    const auto bob = web::auth::find_or_create_user(*h, "golden", "bob");
    REQUIRE(durin::add_user(*h, alice, "alice", true, t));
    REQUIRE(durin::add_user(*h, bob, "bob", false, t));
    for (const auto& host : k_hosts) durin::grant(*h, bob, durin::app_key(host));
    const auto a = durin::sign_in(*h, alice, true, s, t);
    const auto b = durin::sign_in(*h, bob, false, s, t);
    const auto gone = durin::sign_in(*h, bob, false, s, t);
    const auto a_app = open_app(*h, a.session_id, "app.example.test", t);
    const auto a_photos = open_app(*h, a.session_id, "photos.lab", t);
    const auto b_app = open_app(*h, b.session_id, "app.example.test", t);
    const auto gone_app = open_app(*h, gone.session_id, "app.example.test", t);
    durin::sign_out(*h, gone.session_id, t);
    // Signed in 200 s ago and quiet since: live, and due a touch. 400 s: idle. Past its whole life: over.
    const auto quiet = durin::sign_in(*h, bob, false, s, t - 200);
    const auto quiet_app = open_app(*h, quiet.session_id, "app.example.test", t - 200);
    const auto idle = durin::sign_in(*h, bob, false, s, t - 400);
    const auto idle_app = open_app(*h, idle.session_id, "app.example.test", t - 400);
    const auto old = durin::sign_in(*h, alice, true, s, t - s.remember_seconds - 10);
    const auto old_app = open_app(*h, old.session_id, "app.example.test", t - s.remember_seconds - 10);
    h.reset(); // the routes take their own handle

    const std::vector<std::pair<std::string, std::string>> secrets = {
        {a.token, "<alice sign-in>"}, {a_app, "<alice app>"},   {a_photos, "<alice photos>"}, {b_app, "<bob app>"},
        {gone_app, "<bob gone>"},     {quiet_app, "<bob quiet>"}, {idle_app, "<bob idle>"},     {old_app, "<alice old>"}};
    auto masked = [&](std::string line) {
        for (const auto& [secret, label] : secrets) line = replace_all(std::move(line), secret, label);
        return line;
    };

    struct Ask {
        std::string label, host, uri, token;
    };
    const std::string long_path = "/" + std::string(5000, 'a');
    const std::vector<Ask> asks = {
        {"alice at app", "app.example.test", "/inbox?page=2", a_app},
        {"alice app cookie at photos", "photos.lab", "/", a_app},
        {"alice at photos", "photos.lab", "/album/1", a_photos},
        {"bob at app", "app.example.test", "/", b_app},
        {"bob signed out", "app.example.test", "/x", gone_app},
        {"bob quiet 200 s", "app.example.test", "/", quiet_app},
        {"bob idle 400 s", "app.example.test", "/", idle_app},
        {"alice past remember", "app.example.test", "/", old_app},
        {"no cookie", "app.example.test", "/a/b?x=1&y=2 z#f", ""},
        {"no cookie, other domain", "files.other.test", "/a%20b/?q=ü", ""},
        {"garbage cookie", "app.example.test", "/", "not-a-token"},
        {"long cookie", "app.example.test", "/", std::string(200, 'x')},
        {"sign-in cookie at app", "app.example.test", "/", a.token},
        {"upper case and port", "APP.Example.Test:8443", "/", a_app},
        {"host list", "app.example.test, evil.com", "/", a_app},
        {"ipv6 literal", "[::1]:443", "/", a_app},
        {"auth host", "auth.example.test", "/", a.token},
        {"stranger host", "evil.com", "/", a_app},
        {"bare domain", "example.test", "/", a_app},
        {"bad label", "a_b.example.test", "/", a_app},
        {"deep host", "a.b.example.test", "/", ""},
        {"scheme-relative path", "app.example.test", "//evil.com/x", ""},
        {"backslash path", "app.example.test", "/\\evil.com", ""},
        {"control character", "app.example.test", std::string("/a\x01") + "b", ""},
        {"no path", "app.example.test", "", ""},
        {"long path", "app.example.test", long_path, ""},
    };
    out << "# /.durin/verify\n";
    for (const auto& q : asks) {
        out << q.label << " | " << printable(q.host) << " " << printable(q.uri) << " -> "
            << masked(dump(route_verify::render_get(proxied(q.host, q.uri, q.token)))) << "\n";
    }
    {
        auto req = direct("app.example.test"); // no X-Forwarded-Host: Host is the gated host
        req.cookies.data[std::string(durin::cookie_name)] = a_app;
        out << "host header only -> " << masked(dump(route_verify::render_get(req))) << "\n";
    }
    out << "# /.durin/auth-request\n";
    for (const auto& q : asks) {
        const std::string url = "https://" + q.host + q.uri;
        out << q.label << " | " << printable(url) << " -> " << masked(dump(route_auth_request::render_get(asked_url(url, q.token)))) << "\n";
    }
    for (const std::string url : {"app.example.test/x", "https://user@app.example.test/x", "https://app.example.test", "http://app.example.test/y",
                                  "https://app.example.test:8443/z?q=1", "", "://"}) {
        out << printable(url) << " -> " << masked(dump(route_auth_request::render_get(asked_url(url, a_app)))) << "\n";
    }

    // The quiet sign-in was touched by the requests above, so it outlives its old idle limit.
    {
        auto w = wdb();
        out << "# touch\n";
        out << "bob quiet, 250 s on: " << (durin::check(w, quiet_app, "app.example.test", s, durin::now() + 250) ? "live" : "ended") << "\n";
        out << "bob quiet, 320 s on: " << (durin::check(w, quiet_app, "app.example.test", s, durin::now() + 320) ? "live" : "ended") << "\n";
    }

    out << "# /.durin/start\n";
    for (const std::string host : {"app.example.test", "PHOTOS.lab:443", "auth.example.test", "evil.com"}) {
        for (const std::string rd : {"", "/x?y=1&z=a b", "//evil.com", "https://evil.com/", "relative"}) {
            auto req = direct(host);
            if (!rd.empty()) req.query.data["rd"] = rd;
            const auto resp = route_start::render_get(req);
            std::string line = dump(resp);
            const auto nonce = resp.cookies.get(durin::nonce_cookie_name);
            if (!nonce.empty()) {
                CHECK(nonce.size() == 43);
                line = replace_all(std::move(line), durin::hash(nonce), "<hash of nonce>");
                line = replace_all(std::move(line), nonce, "<nonce>");
            }
            out << host << " rd=" << rd << " -> " << line << "\n";
        }
    }

    out << "# /.durin/callback\n";
    struct Back {
        std::string label, host, code_host, parent, nonce_sent, rd, code_override;
        bool use_override = false;
    };
    const std::vector<Back> backs = {
        {"alice, remembered", "app.example.test", "app.example.test", a.session_id, "n1", "/inbox?page=2", "", false},
        {"bob, not remembered", "mail.example.test", "mail.example.test", b.session_id, "n1", "/", "", false},
        {"no rd", "app.example.test", "app.example.test", a.session_id, "n1", "", "", false},
        {"bad rd", "app.example.test", "app.example.test", a.session_id, "n1", "//evil.com", "", false},
        {"code for another host", "app.example.test", "photos.lab", a.session_id, "n1", "/p", "", false},
        {"another browser's nonce", "app.example.test", "app.example.test", a.session_id, "n2", "/p", "", false},
        {"no nonce cookie", "app.example.test", "app.example.test", a.session_id, "", "/p", "", false},
        {"signed-out sign-in", "app.example.test", "app.example.test", gone.session_id, "n1", "/p", "", false},
        {"idle sign-in", "app.example.test", "app.example.test", idle.session_id, "n1", "/p", "", false},
        {"garbage code", "app.example.test", "app.example.test", a.session_id, "n1", "/p", "nope", true},
        {"no code", "app.example.test", "app.example.test", a.session_id, "n1", "/p", "", true},
        {"long code", "app.example.test", "app.example.test", a.session_id, "n1", "/p", std::string(200, 'c'), true},
        {"auth host", "auth.example.test", "app.example.test", a.session_id, "n1", "/p", "", false},
        {"stranger host", "evil.com", "app.example.test", a.session_id, "n1", "/p", "", false},
    };
    for (const auto& c : backs) {
        std::string code;
        {
            auto w = wdb();
            code = durin::mint_code(w, c.parent, c.code_host, durin::hash("n1"));
        }
        auto req = direct(c.host);
        if (!c.use_override) req.query.data["code"] = code;
        if (c.use_override && !c.code_override.empty()) req.query.data["code"] = c.code_override;
        if (!c.rd.empty()) req.query.data["rd"] = c.rd;
        if (!c.nonce_sent.empty()) req.cookies.data[std::string(durin::nonce_cookie_name)] = c.nonce_sent;
        const auto resp = route_callback::render_get(req);
        std::string line = dump(resp);
        const auto token = resp.cookies.get(durin::cookie_name);
        std::string who = "-";
        if (!token.empty()) {
            line = replace_all(std::move(line), token, "<new session>");
            who = masked(dump(route_verify::render_get(proxied(c.host, "/", token))));
        }
        out << c.label << " -> " << line << " | then verify: " << who << "\n";
        // Used or not, the code is spent: a second try starts over.
        if (!c.use_override && durin::is_app_host(c.host)) out << "  again -> " << dump(route_callback::render_get(req)) << "\n";
    }

    out << "# /.durin/ask\n";
    for (const std::string domain : {"auth.example.test", "AUTH.example.test", "photos.lab", "a.b.lab", "X.LAB", "lab", "app.example.test",
                                     "files.other.test", "evil.com", "photos.lab.evil.com", "-x.lab", "x..lab", ""}) {
        auto req = direct("127.0.0.1:3130");
        if (!domain.empty()) req.query.data["domain"] = domain;
        out << "[" << domain << "] -> " << dump(route_ask::render_get(req)) << "\n";
    }

    // A page's worth of requests at once, with a sign-in that is due a touch.
    out << "# concurrent\n";
    {
        std::vector<web::Request> reqs;
        std::string due_token;
        {
            auto w = wdb();
            const auto due = durin::sign_in(w, bob, false, s, durin::now() - 200);
            for (const auto& host : k_hosts) {
                const auto token = open_app(w, due.session_id, host, durin::now() - 200);
                reqs.push_back(proxied(host, "/", token));
                if (due_token.empty()) due_token = token;
            }
        }
        reqs.push_back(proxied("app.example.test", "/", a_app));
        reqs.push_back(proxied("app.example.test", "/nobody", ""));
        std::atomic<int> ok{0};
        std::atomic<int> sent_away{0};
        std::atomic<int> other{0};
        std::vector<std::thread> pool;
        for (int th = 0; th < 8; ++th) {
            pool.emplace_back([&, th] {
                for (int i = 0; i < 200; ++i) {
                    const auto& req = reqs[static_cast<std::size_t>(th + i) % reqs.size()];
                    const auto resp = route_verify::render_get(req);
                    const bool anon = req.cookies.data.empty();
                    if (!anon && resp.status.code == 200 && resp.headers.get(s.user_header) == ((th + i) % 10 == 8 ? "alice" : "bob")) {
                        ++ok;
                    } else if (anon && resp.status.code == 302 && resp.location == "https://app.example.test/.durin/start?rd=%2Fnobody") {
                        ++sent_away;
                    } else {
                        ++other;
                    }
                }
            });
        }
        for (auto& th : pool) th.join();
        auto w = wdb();
        out << "signed in: " << ok.load() << ", sent to sign in: " << sent_away.load() << ", wrong: " << other.load() << "\n";
        out << "due sign-in, 250 s on: " << (durin::check(w, due_token, k_hosts[0], s, durin::now() + 250) ? "live" : "ended") << "\n";
    }

    const std::string got = out.str();
    if (std::getenv("DURIN_GOLDEN_WRITE") != nullptr) {
        std::filesystem::create_directories(std::filesystem::path(golden_path()).parent_path());
        std::ofstream(golden_path(), std::ios::binary) << got;
    }
    std::ifstream in(golden_path(), std::ios::binary);
    std::stringstream want;
    want << in.rdbuf();
    if (got != want.str()) {
        const std::string actual = golden_path() + ".actual";
        std::ofstream(actual, std::ios::binary) << got;
        FAIL("routes differ from " << golden_path() << "; see " << actual);
    }
    SUCCEED();
}

// An app's own Sign out button: a form on the app's page posting to its /.durin/logout.
TEST_CASE("an app's Sign out ends that app's session only and goes to the app's front page") {
    std::unique_ptr<W> h(new W(wdb())); // NOLINT: a handle cannot move
    const long long t = durin::now();
    const auto carol = web::auth::find_or_create_user(*h, "signout", "carol");
    REQUIRE(durin::add_user(*h, carol, "carol", false, t));
    durin::grant(*h, carol, "app");
    durin::grant(*h, carol, "photos");
    const auto in = durin::sign_in(*h, carol, false, durin::settings(), t);
    const auto app = open_app(*h, in.session_id, "app.example.test", t);
    const auto photos = open_app(*h, in.session_id, "photos.lab", t);
    h.reset(); // the routes take their own handle
    auto at = [&](std::string_view host, const std::string& token) {
        return route_verify::render_get(proxied(host, "/", token)).status.code;
    };
    auto post = [&](std::string_view origin) {
        auto req = direct("app.example.test");
        if (!origin.empty()) {
            req.headers.data["origin"] = std::string(origin);
        }
        req.cookies.data[std::string(durin::cookie_name)] = app;
        return req;
    };

    // Cross-site, from another app, with no word on where it came from, or as a GET: nothing happens.
    CHECK(route_logout::render_post(post("https://evil.com")).status.code == 403);
    CHECK(route_logout::render_post(post("https://photos.lab")).status.code == 403);
    CHECK(route_logout::render_post(post("null")).status.code == 403);
    CHECK(route_logout::render_post(post("")).status.code == 403);
    const auto got = route_logout::render_get(post("https://app.example.test"));
    CHECK(got.status.code == 405);
    CHECK(got.cookies.data.empty());
    CHECK(at("app.example.test", app) == 200);

    auto other_host = post("https://auth.example.test");
    other_host.headers.data["host"] = "auth.example.test";
    CHECK(route_logout::render_post(other_host).status.code == 404); // app hosts only

    const auto out = route_logout::render_post(post("https://app.example.test"));
    CHECK(out.status.code == 303);
    CHECK(out.location == "/");
    CHECK(out.cookies.data.at(std::string(durin::cookie_name)).empty());
    CHECK(at("app.example.test", app) == 302);
    CHECK(at("photos.lab", photos) == 200); // other apps stay signed in
    {
        auto r = wdb();
        CHECK(durin::check(r, in.token, "auth.example.test")); // and so does the sign-in at the auth host
    }
    CHECK(route_logout::render_post(post("https://app.example.test")).status.code == 303); // again: still fine
}

// The landing page's Sign in, while the page's script still sends a request (a pagehide beacon) that forward
// auth sends to /.durin/start; another tab's Sign in; then one Continue (the auth host mints the code for
// the hash it was given, as GET /?rd=&n=&go=1 does). The code must open the app at once: no second round.
TEST_CASE("from an app's Sign in, one Continue opens the app, whatever else the app's page sends to /.durin/start") {
    for (const bool remember : {false, true}) {
        CAPTURE(remember);
        std::unique_ptr<W> h(new W(wdb())); // NOLINT: a handle cannot move
        const auto dave = web::auth::find_or_create_user(*h, "oneclick", "dave");
        if (durin::name_of(*h, dave).empty()) {
            REQUIRE(durin::add_user(*h, dave, "dave", false));
            durin::grant(*h, dave, "app");
        }
        const auto in = durin::sign_in(*h, dave, remember);
        h.reset(); // the routes take their own handle

        std::map<std::string, std::string> jar; // the browser's cookies on app.example.test
        auto keep = [&](const web::Response& r) {
            for (const auto& [k, v] : r.cookies.data) {
                if (v.empty()) {
                    jar.erase(k);
                } else {
                    jar[k] = v;
                }
            }
        };
        auto start = [&](std::string_view rd, std::initializer_list<std::pair<std::string, std::string>> headers) {
            auto req = direct("app.example.test");
            req.query.data["rd"] = std::string(rd);
            for (const auto& [k, v] : headers) {
                req.headers.data[k] = v;
            }
            for (const auto& [k, v] : jar) {
                req.cookies.data[k] = v;
            }
            auto resp = route_start::render_get(req);
            keep(resp);
            return resp;
        };
        auto hash_in = [](const std::string& location) {
            const auto at = location.rfind("&n=");
            return at == std::string::npos ? std::string() : location.substr(at + 3);
        };
        const std::initializer_list<std::pair<std::string, std::string>> navigate = {{"sec-fetch-mode", "navigate"},
                                                                                     {"sec-fetch-dest", "document"}};

        // Sign in on the landing page.
        const auto first = start("/inbox", navigate);
        REQUIRE(first.status.code == 302);
        const auto n = hash_in(first.location);
        REQUIRE(durin::is_nonce_hash(n));

        // The page's beacon, signed out: forward auth sends it to start, which must leave the nonce alone.
        const auto beacon = route_verify::render_get(proxied("app.example.test", "/trace"));
        REQUIRE(beacon.status.code == 302);
        REQUIRE(beacon.location == "https://app.example.test/.durin/start?rd=%2Ftrace");
        const auto fetched = start("/trace", {{"sec-fetch-mode", "cors"}, {"sec-fetch-dest", "empty"}});
        CHECK(fetched.status.code == 401);
        CHECK(fetched.cookies.data.empty());
        CHECK(start("/", {{"sec-fetch-mode", "navigate"}, {"sec-purpose", "prefetch"}}).cookies.data.empty());

        // Sign in again in another tab, or from a browser that sends no Sec-Fetch-*: the same nonce.
        CHECK(hash_in(start("/", navigate).location) == n);
        CHECK(hash_in(start("/", {}).location) == n);

        // Continue, once.
        std::string code;
        {
            auto w = wdb();
            code = durin::mint_code(w, in.session_id, "app.example.test", n);
        }
        auto back = direct("app.example.test");
        back.query.data["code"] = code;
        back.query.data["rd"] = "/inbox";
        for (const auto& [k, v] : jar) {
            back.cookies.data[k] = v;
        }
        const auto opened = route_callback::render_get(back);
        keep(opened);
        REQUIRE(opened.status.code == 302);
        CHECK(opened.location == "/inbox"); // in the app, not back at /.durin/start for another round
        CHECK(opened.cookie_max_age.has_value() == remember);
        CHECK_FALSE(jar.contains(std::string(durin::nonce_cookie_name))); // spent
        REQUIRE(jar.contains(std::string(durin::cookie_name)));
        const auto app =
            route_verify::render_get(proxied("app.example.test", "/inbox", jar.at(std::string(durin::cookie_name))));
        CHECK(app.status.code == 200);
        CHECK(app.headers.get(durin::settings().user_header) == "dave");

        // The next sign-in from this browser gets a new nonce.
        CHECK(hash_in(start("/", navigate).location) != n);
    }
}

// ── benchmarks (hidden: run by name) ─────────────────────────────────────────

TEST_CASE("bench_verify_hit", "[.bench]") {
    const auto w = bench_world();
    const auto reqs = hit_requests(w);
    bench("verify_hit", [&](std::uint64_t i) { return route_verify::render_get(reqs[i % reqs.size()]).status.code == 200; });
}

TEST_CASE("bench_verify_hit_mt", "[.bench]") {
    const auto w = bench_world();
    const auto reqs = hit_requests(w);
    bench_threads("verify_hit_mt", 8, [&](std::uint64_t i) { return route_verify::render_get(reqs[i % reqs.size()]).status.code == 200; });
}

TEST_CASE("bench_verify_miss", "[.bench]") {
    const auto w = bench_world();
    std::vector<web::Request> reqs;
    for (std::size_t i = 0; i < 64; ++i) reqs.push_back(proxied(k_hosts[i % k_hosts.size()], k_paths[i % k_paths.size()]));
    bench("verify_miss", [&](std::uint64_t i) {
        const auto r = route_verify::render_get(reqs[i % reqs.size()]);
        return r.status.code == 302 && r.location.size() > 40;
    });
}

TEST_CASE("bench_verify_stale", "[.bench]") {
    const auto w = bench_world();
    std::vector<web::Request> reqs;
    for (std::size_t i = 0; i < 256; ++i) {
        reqs.push_back(proxied(k_hosts[i % k_hosts.size()], k_paths[i % k_paths.size()], durin::hash("stale-" + std::to_string(i)).substr(0, 43)));
    }
    bench("verify_stale", [&](std::uint64_t i) { return route_verify::render_get(reqs[i % reqs.size()]).status.code == 302; });
}

TEST_CASE("bench_auth_request_hit", "[.bench]") {
    const auto w = bench_world();
    std::vector<web::Request> reqs;
    for (std::size_t i = 0; i < w.apps.size(); ++i) {
        reqs.push_back(asked_url("https://" + w.apps[i].host + k_paths[i % k_paths.size()], w.apps[i].token));
    }
    bench("auth_request_hit", [&](std::uint64_t i) { return route_auth_request::render_get(reqs[i % reqs.size()]).status.code == 200; });
}

TEST_CASE("bench_start", "[.bench]") {
    std::vector<web::Request> reqs;
    for (std::size_t i = 0; i < 64; ++i) {
        auto req = direct(k_hosts[i % k_hosts.size()]);
        req.query.data["rd"] = k_paths[i % k_paths.size()];
        reqs.push_back(std::move(req));
    }
    bench("start", [&](std::uint64_t i) {
        const auto r = route_start::render_get(reqs[i % reqs.size()]);
        return r.status.code == 302 && r.cookies.data.size() == 1;
    });
}

// The auth host's half (a signed-in browser arrives with ?rd=&n= and leaves with a code), then the app
// host's callback. One op is one app host opened.
TEST_CASE("bench_handoff", "[.bench]") {
    const auto w = bench_world();
    const std::string nonce = "bench-nonce";
    const std::string nonce_hash = durin::hash(nonce);
    std::vector<web::Request> arrivals;
    for (std::size_t i = 0; i < w.signins.size(); ++i) {
        auto req = direct("auth.example.test");
        req.cookies.data[std::string(durin::cookie_name)] = w.signins[i].token;
        req.query.data["rd"] = "https://" + k_hosts[i % k_hosts.size()] + k_paths[i % k_paths.size()];
        req.query.data["n"] = nonce_hash;
        arrivals.push_back(std::move(req));
    }
    bench("handoff", [&](std::uint64_t i) {
        const auto& req = arrivals[i % arrivals.size()];
        std::string code;
        std::optional<durin::Target> target;
        {
            auto h = resources::main_db<db::Write>();
            const auto who = durin::auth_session(h, req);
            target = durin::parse_target(req.query.get("rd"));
            const auto n = req.query.get("n");
            if (!who || !target || !durin::is_nonce_hash(n)) return false;
            code = durin::mint_code(h, who->parent_id, target->host, n);
        }
        auto back = direct(target->host);
        back.query.data["code"] = code;
        back.query.data["rd"] = target->path;
        back.cookies.data[std::string(durin::nonce_cookie_name)] = nonce;
        const auto r = route_callback::render_get(back);
        return r.status.code == 302 && r.location == target->path && !r.cookies.get(durin::cookie_name).empty();
    });
}

TEST_CASE("bench_ask", "[.bench]") {
    const std::vector<std::string> domains = {"auth.example.test", "photos.lab", "files.lab", "app.example.test", "evil.com", "a.b.lab", "lab", "X.Lab"};
    std::vector<web::Request> reqs;
    for (const auto& d : domains) {
        auto req = direct("127.0.0.1:3130");
        req.query.data["domain"] = d;
        reqs.push_back(std::move(req));
    }
    bench("ask", [&](std::uint64_t i) {
        const auto code = route_ask::render_get(reqs[i % reqs.size()]).status.code;
        return code == 200 || code == 403;
    });
}

// After a passkey check: a new sign-in row (and the sweep of old ones that comes with it).
TEST_CASE("bench_sign_in", "[.bench]") {
    const auto w = bench_world();
    bench("sign_in", [&](std::uint64_t i) {
        auto h = resources::main_db<db::Write>();
        const auto st = durin::sign_in(h, w.signins[i % w.signins.size()].user_id, i % 2 == 0);
        return st.token.size() == 43;
    });
}

// What the account page reads: who is signed in, whether they are an owner, and the hosts they have open.
TEST_CASE("bench_account", "[.bench]") {
    const auto w = bench_world();
    std::vector<web::Request> reqs;
    for (const auto& si : w.signins) {
        auto req = direct("auth.example.test");
        req.cookies.data[std::string(durin::cookie_name)] = si.token;
        reqs.push_back(std::move(req));
    }
    bench("account", [&](std::uint64_t i) {
        auto h = resources::main_db<db::Write>();
        const auto who = durin::auth_session(h, reqs[i % reqs.size()]);
        if (!who) return false;
        (void)durin::is_owner(h, who->user_id);
        return durin::hosts_of(h, who->parent_id).size() == k_hosts.size();
    });
}
