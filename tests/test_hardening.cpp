// The whole server path, socket to socket, on a throwaway database: the generated routes with their
// guards, site_init's middleware and error handlers. Covers what the unit tests on durin.hpp cannot:
// rate limits on the sign-in hand-off, headers on error answers, and a registration that fails half way.
#include <catch2/catch_test_macros.hpp>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <map>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

#include "../app/components/ui.cpp"
#include "../app/layouts/layout_main.cpp"
#include "routes.cpp" // generated: every route file, site_init and routes::setup

#include "webauthn_soft_authenticator.hpp"

namespace {

std::string g_dir; // NOLINT: the throwaway working directory, removed at exit

// Before anything reads the environment or opens data/durin.db.
[[maybe_unused]] const int ready = [] {
    setenv("DURIN_AUTH_HOST", "auth.example.test", 1);
    setenv("DURIN_DOMAINS", "lab", 1);
    setenv("REVET_COOKIE_KEY", std::string(64, 'a').c_str(), 1);
    setenv("REVET_TRUSTED_PROXIES", "127.0.0.1", 1); // as the durin script sets it
    unsetenv("DURIN_CERT_HOSTS");
    unsetenv("DURIN_USER_HEADER");
    char dir[] = "/tmp/durin_hardening_XXXXXX";
    if (mkdtemp(dir) == nullptr || chdir(dir) != 0 || mkdir("data", 0700) != 0) {
        std::fputs("test_hardening: no throwaway directory\n", stderr);
        std::_Exit(2);
    }
    g_dir = dir;
    std::atexit([] {
        std::error_code ec;
        std::filesystem::remove_all(g_dir, ec);
    });
    return 0;
}();

using Headers = std::vector<std::pair<std::string, std::string>>;

struct Reply {
    int status = 0;
    std::string head; // status line and headers, lower case
    std::string body;
    std::map<std::string, std::string> cookies;
};

auto all_routes() -> const std::vector<web::Route>& {
    static const std::vector<web::Route> r = [] {
        route_site_init::site_init();
        std::vector<web::Route> out;
        routes::setup(out);
        return out;
    }();
    return r;
}

// One request as the proxy on this machine passes it on for the visitor at `client`.
auto send(std::string_view method, std::string_view target, std::string_view host, std::string_view client, const Headers& extra = {},
          const std::string& body = "") -> Reply {
    const auto& routes = all_routes();
    std::string req = std::string(method) + " " + std::string(target) + " HTTP/1.1\r\nHost: " + std::string(host) +
                      "\r\nX-Forwarded-For: " + std::string(client) + "\r\nConnection: close\r\n";
    for (const auto& [k, v] : extra) req += k + ": " + v + "\r\n";
    if (!body.empty()) req += "Content-Type: application/json\r\nContent-Length: " + std::to_string(body.size()) + "\r\n";
    req += "\r\n" + body;

    int fds[2];
    REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
    const int room = 1 << 20; // the answer is read after the server is done writing it
    (void)::setsockopt(fds[0], SOL_SOCKET, SO_SNDBUF, &room, sizeof room);
    (void)::setsockopt(fds[1], SOL_SOCKET, SO_RCVBUF, &room, sizeof room);
    REQUIRE(::write(fds[1], req.data(), req.size()) == static_cast<ssize_t>(req.size()));
    const std::string peer = "127.0.0.1";
    std::string io;
    web::detail::handle_client_request(fds[0], routes, &peer, io, false); // closes its end
    std::string raw;
    char buf[8192];
    for (ssize_t n = 0; (n = ::read(fds[1], buf, sizeof buf)) > 0;) raw.append(buf, static_cast<std::size_t>(n));
    ::close(fds[1]);

    Reply out;
    const auto split = raw.find("\r\n\r\n");
    REQUIRE(split != std::string::npos);
    const auto head = raw.substr(0, split + 2);
    out.body = raw.substr(split + 4);
    out.status = std::atoi(head.c_str() + head.find(' '));
    for (std::size_t at = 0; at < head.size();) {
        const auto end = head.find("\r\n", at);
        const auto line = head.substr(at, end - at);
        at = end + 2;
        if (durin::lower(line).starts_with("set-cookie: ")) {
            const auto pair = line.substr(12, line.find(';') - 12);
            const auto eq = pair.find('=');
            out.cookies[pair.substr(0, eq)] = pair.substr(eq + 1);
        }
    }
    out.head = durin::lower(head);
    return out;
}

void check_headers(const Reply& r) {
    CAPTURE(r.head);
    CHECK(r.head.contains("cache-control: no-store"));
    CHECK(r.head.contains("referrer-policy: no-referrer"));
    CHECK(r.head.contains("x-content-type-options: nosniff"));
    CHECK(r.head.contains("x-frame-options: deny"));
    CHECK(r.head.contains("content-security-policy: default-src 'self'"));
}

auto count(std::string_view sql) -> long long {
    auto h = resources::main_db<db::Write>();
    return h.scalar<long long>(std::string(sql)).value_or(-1);
}

void sql(const std::string& text) {
    auto h = resources::main_db<db::Write>();
    h.exec(text);
}

struct Undo { // runs SQL on the way out, so a failed check leaves the database whole for the next test
    std::string text;
    explicit Undo(std::string t) : text(std::move(t)) {}
    ~Undo() { sql(text); }
    Undo(const Undo&) = delete;
    auto operator=(const Undo&) -> Undo& = delete;
};

// A browser on the auth host with a CSRF cookie, which registers a passkey with an invite.
struct Browser {
    std::string client;
    std::string csrf;
    std::string cookie;

    explicit Browser(std::string ip) : client(std::move(ip)) {
        const auto page = send("GET", "/", "auth.example.test", client);
        REQUIRE(page.status == 200);
        const auto at = page.body.find("data-csrf=\"");
        REQUIRE(at != std::string::npos);
        csrf = page.body.substr(at + 11, page.body.find('"', at + 11) - at - 11);
        for (const auto& [k, v] : page.cookies) cookie += (cookie.empty() ? "" : "; ") + k + "=" + v;
    }
    [[nodiscard]] auto post(std::string_view path, const std::string& json) const -> Reply {
        return send("POST", path, "auth.example.test", client, {{"Cookie", cookie}, {"X-CSRF-Token", csrf}}, json);
    }
    [[nodiscard]] auto join(soft::Authenticator& a, const std::string& name, const std::string& invite) const -> Reply {
        const auto start = post("/passkey/register/options", R"({"name":")" + name + R"(","invite":")" + invite + R"("})");
        CAPTURE(start.body);
        REQUIRE(start.status == 200);
        revet::json::Document doc(start.body);
        auto root = doc.root();
        const auto challenge = static_cast<std::string>(root.at("options").at("challenge"));
        a.rp_id = "auth.example.test";
        a.origin = "https://auth.example.test";
        const auto r = a.registration(*web::webauthn::base64url_decode(challenge));
        const auto b64 = [](const std::string& raw) { return web::webauthn::base64url_encode(raw); };
        return post("/passkey/register/finish",
                    R"({"challenge_id":")" + std::string(root.get("challenge_id", "")) + R"(","client_data_json":")" + b64(r.client_data_json) +
                        R"(","attestation_object":")" + b64(r.attestation_object) + R"(","label":"test","name":")" + name +
                        R"(","invite":")" + invite + R"("})");
    }
};

auto new_link() -> std::string {
    auto h = resources::main_db<db::Write>();
    return durin::mint_owner_link(h);
}

} // namespace

TEST_CASE("the sign-in hand-off is rate limited per visitor, start and callback together") {
    const std::string app = "app.example.test";
    int limited = 0;
    Reply last;
    for (int i = 0; i < 100; ++i) {
        auto r = i % 2 == 0 ? send("GET", "/.durin/start?rd=/", app, "203.0.113.1") : send("GET", "/.durin/callback?code=x", app, "203.0.113.1");
        if (i < 40) CHECK(r.status == 302); // a browser that reopens a window full of apps gets through
        if (r.status == 429) {
            ++limited;
            last = std::move(r);
        }
    }
    CHECK(limited >= 30);
    CHECK(last.head.contains("retry-after: "));
    check_headers(last);
    // Another visitor is not affected, nor is forward auth, which proxies call for everybody.
    CHECK(send("GET", "/.durin/start?rd=/", app, "203.0.113.2").status == 302);
    for (int i = 0; i < 100; ++i) {
        REQUIRE(send("GET", "/.durin/verify", "127.0.0.1", "203.0.113.1", {{"X-Forwarded-Host", app}, {"X-Forwarded-Uri", "/"}}).status == 302);
    }
}

TEST_CASE("a signed-out page's own requests do not use up its visitor's sign-in") {
    const std::string app = "app.example.test";
    for (int i = 0; i < 200; ++i) { // thumbnails and polling, which forward auth sends to start
        REQUIRE(send("GET", "/.durin/start?rd=/t.jpg", app, "203.0.113.6", {{"Sec-Fetch-Mode", "no-cors"}}).status == 401);
    }
    CHECK(send("GET", "/.durin/start?rd=/", app, "203.0.113.6", {{"Sec-Fetch-Mode", "navigate"}}).status == 302);
    // The callback does its work whatever the header says, so there it always counts.
    int limited = 0;
    for (int i = 0; i < 100; ++i) {
        limited += send("GET", "/.durin/callback?code=x", app, "203.0.113.7", {{"Sec-Fetch-Mode", "no-cors"}}).status == 429 ? 1 : 0;
    }
    CHECK(limited >= 30);
}

TEST_CASE("every answer carries the security headers, errors and Envoy's check address too") {
    const Headers asks = {{"X-Forwarded-Host", "app.example.test"}, {"X-Forwarded-Uri", "/inbox"}};
    const auto envoy = send("GET", "/.durin/verify/inbox", "127.0.0.1", "203.0.113.3", asks);
    CHECK(envoy.status == 302);
    CHECK(envoy.head.contains("location: https://app.example.test/.durin/start?rd=%2finbox"));
    check_headers(envoy);

    const auto missing = send("GET", "/nothing-here", "auth.example.test", "203.0.113.3");
    CHECK(missing.status == 404);
    check_headers(missing);

    const auto method = send("PUT", "/.durin/verify", "127.0.0.1", "203.0.113.3", asks);
    CHECK(method.status == 405);
    check_headers(method);
}

TEST_CASE("forward auth that fails inside answers 500 with the headers, never 200, at either address") {
    (void)all_routes();
    sql("ALTER TABLE durin_users RENAME TO durin_users_away");
    const Undo back("ALTER TABLE durin_users_away RENAME TO durin_users");
    for (const std::string path : {"/.durin/verify", "/.durin/verify/inbox"}) {
        CAPTURE(path);
        const auto r = send("GET", path, "127.0.0.1", "203.0.113.4",
                            {{"X-Forwarded-Host", "app.example.test"}, {"X-Forwarded-Uri", "/inbox"}, {"Cookie", "__Host-durin=" + std::string(43, 'z')}});
        CHECK(r.status == 500);
        CHECK_FALSE(r.head.contains("remote-user"));
        check_headers(r);
    }
}

TEST_CASE("a registration that fails half way leaves no account behind and the link and passkey usable") {
    const Browser b("203.0.113.5");
    const auto link = new_link();
    const auto accounts = count("SELECT COUNT(*) FROM durin_users");
    const auto users = count("SELECT COUNT(*) FROM auth_users");
    soft::Authenticator a;
    {
        // The account's row cannot be written, as when another process holds the database.
        sql("CREATE TRIGGER no_accounts BEFORE INSERT ON durin_users BEGIN SELECT RAISE(ABORT, 'busy'); END");
        const Undo drop("DROP TRIGGER no_accounts");
        CHECK(b.join(a, "alice", link).status == 500);
        CHECK(count("SELECT COUNT(*) FROM durin_users") == accounts);
        CHECK(count("SELECT COUNT(*) FROM auth_users") == users);
        CHECK(count("SELECT COUNT(*) FROM auth_passkeys") == 0);
    }
    const auto again = b.join(a, "alice", link); // the same link, the same passkey
    CAPTURE(again.body);
    CHECK(again.status == 200);
    CHECK(count("SELECT COUNT(*) FROM durin_users WHERE name = 'alice' AND owner = 1") == 1);
    CHECK(count("SELECT COUNT(*) FROM auth_users") == users + 1);
}

namespace {

auto body_has(const Reply& r, std::string_view text) -> bool {
    return r.body.contains(text);
}

// A signed-in account at the auth host, as its Cookie header.
auto signed_in(const std::string& name, bool owner, std::string& user_id) -> std::string {
    (void)all_routes(); // makes the tables
    auto h = resources::main_db<db::Write>();
    user_id = web::auth::find_or_create_user(h, "test", name);
    if (durin::name_of(h, user_id).empty()) REQUIRE(durin::add_user(h, user_id, name, owner));
    return std::string(durin::cookie_name) + "=" + durin::sign_in(h, user_id, true).token;
}

auto related() -> std::string {
    return send("GET", "/.well-known/webauthn", "auth.example.test", "203.0.113.10").body;
}

auto ask_verify(const std::string& forwarded, const std::string& host = "127.0.0.1:3130") -> Reply {
    return send("GET", "/.durin/verify", host, "203.0.113.11", {{"X-Forwarded-Host", forwarded}, {"X-Forwarded-Uri", "/"}});
}

} // namespace

TEST_CASE("with no DURIN_APP_NAMES an owner can hand out the apps people have opened") {
    std::string owner;
    std::string member;
    (void)all_routes();
    const auto cookie = signed_in("olive", true, owner);
    (void)signed_in("mia", false, member);
    {
        auto h = resources::main_db<db::Write>();
        durin::sign_in_app(h, owner, "wiki.example.test", true);
        durin::sign_in_app(h, owner, "wiki.lab", true); // the same app on another domain: one button
    }
    const auto page = send("GET", "/", "auth.example.test", "203.0.113.12", {{"Cookie", cookie}});
    REQUIRE(page.status == 200);
    CHECK(body_has(page, "name=\"app_wiki\"")); // a tick box in the invite dialog
    const auto button = page.body.find("&quot;app&quot;:&quot;wiki&quot;"); // and a button in the member's row
    CHECK((button != std::string::npos || body_has(page, R"("app":"wiki")")));
    // An app someone already has can be seen and taken away, whatever else is on offer.
    {
        auto h = resources::main_db<db::Write>();
        REQUIRE(durin::grant(h, member, "oldapp"));
    }
    const auto again = send("GET", "/", "auth.example.test", "203.0.113.12", {{"Cookie", cookie}});
    CHECK(body_has(again, ">oldapp</button>"));
}

TEST_CASE("Use another account on the no-access page goes on to the same app") {
    std::string member;
    (void)all_routes();
    const auto cookie = signed_in("noah", false, member);
    const std::string n(64, 'a');
    const auto page = send("GET", "/?rd=https%3A%2F%2Fapp.example.test%2Finbox&n=" + n, "auth.example.test", "203.0.113.13", {{"Cookie", cookie}});
    REQUIRE(body_has(page, "have access to"));
    CAPTURE(page.body);
    CHECK(body_has(page, "name=\"rd\""));
    CHECK(body_has(page, "https://app.example.test/inbox"));
    CHECK(body_has(page, "name=\"n\""));
    CHECK(body_has(page, n));
}

TEST_CASE("a passkey sign-in on the app's page always loads the page it asked for") {
    if (std::system("command -v node >/dev/null 2>&1") != 0) SKIP("needs node");
    const auto js = send("GET", "/.durin/signin.js", "app.example.test", "203.0.113.14");
    REQUIRE(js.status == 200);
    const auto file = std::filesystem::path(g_dir) / "signin.js";
    std::ofstream(file) << js.body;
    const auto runner = std::filesystem::path(__FILE__).parent_path() / "signin_script.mjs";
    const auto result = [&](const std::string& page, const std::string& rd) {
        const auto out = std::filesystem::path(g_dir) / "signin.out";
        const auto cmd = "node '" + runner.string() + "' '" + file.string() + "' '" + page + "' '" + rd + "' >'" + out.string() + "' 2>&1";
        const int st = std::system(cmd.c_str());
        std::ifstream in(out);
        std::string line;
        std::getline(in, line);
        return st == 0 ? line : "failed: " + line;
    };
    CHECK(result("https://app.example.test/", "/") == "loaded /");
    CHECK(result("https://app.example.test/", "/inbox?a=1#top") == "loaded /inbox?a=1#top");
    CHECK(result("https://app.example.test/", "/#/inbox") == "loaded /#/inbox");
    CHECK(result("https://app.example.test/?a=1#x", "/?a=1#/inbox") == "loaded /?a=1#/inbox");
    CHECK(result("https://app.example.test/#x", "/") == "loaded /");
    // Never another site, tabs and line breaks (which browsers drop from an address) included.
    for (const std::string rd : {"//evil.com", "/\\evil.com", "/\t/evil.com", "/\n/evil.com", "https://evil.com/"}) {
        CAPTURE(rd);
        CHECK(result("https://app.example.test/", rd) == "loaded /");
    }
}

TEST_CASE("a write that fails while noting an app host does not fail the visitor's request") {
    (void)all_routes();
    sql("CREATE TRIGGER no_hosts BEFORE INSERT ON durin_app_hosts BEGIN SELECT RAISE(ABORT, 'busy'); END");
    durin::app_hosts_seen().clear();
    {
        const Undo drop("DROP TRIGGER no_hosts");
        CHECK(ask_verify("unlucky.example.test").status == 302);
    }
    CHECK_FALSE(related().contains("unlucky"));
    durin::app_hosts_seen().clear(); // as a minute later
    CHECK(ask_verify("unlucky.example.test").status == 302);
    CHECK(related().contains("https://unlucky.example.test"));
}

TEST_CASE("a host whose write failed is tried again, but not before a minute is up") {
    durin::AppHostsSeen seen;
    CHECK(seen.first_sight("a.lab", 1000));
    CHECK_FALSE(seen.first_sight("a.lab", 1001));
    seen.failed("a.lab", 1005);
    CHECK_FALSE(seen.first_sight("a.lab", 1064));
    CHECK_FALSE(seen.first_sight("b.lab", 1064)); // nor another, which would wait on the same database
    CHECK(seen.first_sight("a.lab", 1065));
    CHECK(seen.first_sight("b.lab", 1065));
}

TEST_CASE("made-up hosts neither enter the passkey list by a forged header nor push out an app in use") {
    std::string owner;
    (void)signed_in("olive", true, owner);
    {
        auto h = resources::main_db<db::Write>();
        durin::sign_in_app(h, owner, "photos.lab", true);
    }
    durin::app_hosts_seen().clear();
    // Straight to Durin's own path on an app host or the sign-in host, naming some other host.
    CHECK(ask_verify("forged-a.example.test", "app.example.test").status == 302);
    CHECK(ask_verify("forged-b.example.test", "auth.example.test").status == 302);
    CHECK_FALSE(related().contains("forged"));
    // Through the check itself, as a proxy with a rule for every name under a domain would pass them on.
    for (int i = 0; i < 300; ++i) REQUIRE(ask_verify("a" + std::to_string(i) + ".lab").status == 302);
    const auto list = related();
    CAPTURE(list);
    CHECK(list.contains("https://photos.lab"));
    CHECK(count("SELECT COUNT(*) FROM durin_app_hosts WHERE used = 0") <= durin::max_unused_hosts);
    durin::app_hosts_seen().clear(); // a restart does not make room for more
    for (int i = 0; i < 100; ++i) REQUIRE(ask_verify("b" + std::to_string(i) + ".lab").status == 302);
    CHECK(count("SELECT COUNT(*) FROM durin_app_hosts WHERE used = 0") <= durin::max_unused_hosts);
    CHECK(related().contains("https://photos.lab"));
    // Signing in at a host that was only asked for moves it up.
    REQUIRE(count("SELECT used FROM durin_app_hosts WHERE host = 'b99.lab'") == 0);
    {
        auto h = resources::main_db<db::Write>();
        durin::sign_in_app(h, owner, "b99.lab", true);
        h.exec("DELETE FROM durin_sessions WHERE host = 'b99.lab'"); // and it stays there
    }
    CHECK(count("SELECT used FROM durin_app_hosts WHERE host = 'b99.lab'") == 1);
    sql("DELETE FROM durin_app_hosts WHERE used = 0 OR host = 'b99.lab'");
}

TEST_CASE("an app host asked for again counts as new, so made-up names in between do not push it out") {
    (void)all_routes();
    sql("DELETE FROM durin_app_hosts WHERE used = 0");
    auto h = resources::main_db<db::Write>();
    durin::note_asked_host(h, "newapp.lab", 1);
    for (int i = 1; i < durin::max_unused_hosts; ++i) durin::note_asked_host(h, "z" + std::to_string(i) + ".lab", 2);
    durin::note_asked_host(h, "newapp.lab", 3);
    durin::note_asked_host(h, "one-more.lab", 4);
    CHECK(h.scalar<long long>("SELECT COUNT(*) FROM durin_app_hosts WHERE host = 'newapp.lab'").value_or(0) == 1);
    CHECK(h.scalar<long long>("SELECT COUNT(*) FROM durin_app_hosts WHERE used = 0").value_or(0) == durin::max_unused_hosts);
    h.exec("DELETE FROM durin_app_hosts WHERE used = 0");
}
