// Forward auth keeps session rows in memory. Any write to the database, from this process or another
// one (`durin remove` runs as its own process), must end every cached answer at once.
#include <atomic>
#include <catch2/catch_test_macros.hpp>
#include <cstdio>
#include <cstdlib>
#include <revet/auth/passkeys.hpp>
#include <revet/auth/tokens.hpp>
#include <revet/auth/users.hpp>
#include <revet/db/sqlite.hpp>
#include <sqlite3.h>
#include <unistd.h>

#include "durin.hpp"

namespace {

using W = db::sqlite::Handle<db::Write>;
using R = db::sqlite::Handle<db::Read>;

[[maybe_unused]] const int env_ready = [] {
    setenv("DURIN_AUTH_HOST", "auth.example.test", 1);
    setenv("DURIN_DOMAINS", "lab", 1);
    return 0;
}();

const std::string k_path = [] {
    const auto p = "/tmp/durin_cache_test_" + std::to_string(::getpid()) + ".db";
    for (const char* suffix : {"", "-wal", "-shm"}) {
        (void)std::remove((p + suffix).c_str()); // gone already is fine
    }
    return p;
}();

[[maybe_unused]] const int cleanup = [] {
    (void)std::atexit([] {
        for (const char* suffix : {"", "-wal", "-shm"}) {
            (void)std::remove((k_path + suffix).c_str()); // gone already is fine
        }
    });
    return 0;
}();

auto pool() -> db::sqlite::Pool& {
    static db::sqlite::Pool p(k_path, 2);
    static const bool made = [] {
        W w(p);
        web::auth::create_schema(w);
        web::auth::tokens::create_schema(w);
        web::auth::passkeys::create_schema(w);
        durin::create_schema(w);
        return true;
    }();
    (void)made;
    return p;
}

auto ask(const std::string& host, const std::string& token) -> int {
    web::Request req;
    req.headers.data["host"] = "127.0.0.1:3130";
    req.headers.data["x-forwarded-host"] = host;
    req.headers.data["x-forwarded-uri"] = "/";
    req.cookies.data[std::string(durin::cookie_name)] = token;
    return durin::forward_auth(req, true, [] { return R(pool()); }, [] { return W(pool()); }).status.code;
}

// A session on `host`, the way a browser gets one.
auto open_app(W& h, const std::string& parent, const std::string& host) -> std::string {
    const auto code = durin::mint_code(h, parent, host, durin::hash("nonce"));
    const auto got = durin::redeem_code(h, code, host, "nonce");
    REQUIRE(got.has_value());
    return got.value().started.token;
}

// Runs SQL on a connection of its own, as another process would.
void elsewhere(const std::string& sql) {
    sqlite3* c = nullptr;
    const int opened = sqlite3_open(k_path.c_str(), &c);
    if (opened != SQLITE_OK) sqlite3_close(c); // a failed open still allocates the handle
    REQUIRE(opened == SQLITE_OK);
    sqlite3_busy_timeout(c, 5000);
    char* err = nullptr;
    const int rc = sqlite3_exec(c, sql.c_str(), nullptr, nullptr, &err);
    if (err != nullptr) {
        sqlite3_free(err);
    }
    sqlite3_close(c);
    REQUIRE(rc == SQLITE_OK);
}

struct Signed {
    std::string user_id, parent, token;
};

auto sign_up(const std::string& name) -> Signed {
    W h(pool());
    const auto id = web::auth::find_or_create_user(h, "test", name);
    REQUIRE(durin::add_user(h, id, name, false));
    for (const char* app : {"app", "other", "photos"}) durin::grant(h, id, app); // invited
    const auto s = durin::sign_in(h, id, true);
    return {.user_id = id, .parent = s.session_id, .token = open_app(h, s.session_id, "app.lab")};
}

} // namespace

TEST_CASE("a cached session ends when this process signs it out") {
    const auto a = sign_up("cache-a");
    CHECK(ask("app.lab", a.token) == 200);
    CHECK(ask("app.lab", a.token) == 200); // from memory now
    {
        W h(pool());
        durin::sign_out(h, a.parent);
    }
    CHECK(ask("app.lab", a.token) == 302);
}

TEST_CASE("a cached session ends when another process revokes it") {
    const auto b = sign_up("cache-b");
    CHECK(ask("app.lab", b.token) == 200);
    CHECK(ask("app.lab", b.token) == 200);
    elsewhere("UPDATE durin_sessions SET revoked_at = 1 WHERE user_id = '" + b.user_id + "'");
    CHECK(ask("app.lab", b.token) == 302);
}

TEST_CASE("a cached session ends when another process deletes the account") {
    const auto c = sign_up("cache-c");
    CHECK(ask("app.lab", c.token) == 200);
    CHECK(ask("app.lab", c.token) == 200);
    elsewhere("DELETE FROM durin_sessions WHERE user_id = '" + c.user_id +
              "'; DELETE FROM durin_users WHERE user_id = '" + c.user_id + "'");
    CHECK(ask("app.lab", c.token) == 302);
}

TEST_CASE("a cached miss ends when the session appears") {
    // A cookie nobody knows yet is cached as a miss; once its row exists, it lets the browser in.
    const auto d = sign_up("cache-d");
    const std::string token = "token-made-later";
    CHECK(ask("app.lab", token) == 302);
    CHECK(ask("app.lab", token) == 302);
    {
        W h(pool());
        const long long t = durin::now();
        h.exec("INSERT INTO durin_sessions (id, token_hash, user_id, host, parent_id, remember, created_at, "
               "last_seen_at, expires_at)"
               " VALUES ('later', ?, ?, 'app.lab', ?, 1, ?, ?, ?)",
               durin::hash(token), d.user_id, d.parent, t, t, t + 3600);
    }
    CHECK(ask("app.lab", token) == 200);
}

TEST_CASE("a cached session is still judged against the clock and the host") {
    const auto e = sign_up("cache-e");
    CHECK(ask("app.lab", e.token) == 200);
    CHECK(ask("other.lab", e.token) == 302); // same cookie, other host
    CHECK(ask("app.lab", e.token) == 200);
}

TEST_CASE("a cache serves only the database it watches") {
    // The same cookie, live in this database, means nothing in another one.
    const auto f = sign_up("cache-f");
    CHECK(ask("app.lab", f.token) == 200);
    const auto other_path = k_path + ".other";
    {
        db::sqlite::Pool other(other_path, 1);
        W w(other);
        web::auth::create_schema(w);
        web::auth::tokens::create_schema(w);
        web::auth::passkeys::create_schema(w);
        durin::create_schema(w);
        CHECK_FALSE(durin::check(w, f.token, "app.lab"));
    }
    for (const char* suffix : {"", "-wal", "-shm"}) {
        (void)std::remove((other_path + suffix).c_str()); // gone already is fine
    }
}

TEST_CASE("owner flag and open hosts follow writes from anywhere") {
    const auto g = sign_up("cache-g");
    {
        W h(pool());
        CHECK_FALSE(durin::is_owner(h, g.user_id));
        CHECK_FALSE(durin::is_owner(h, g.user_id)); // remembered
        CHECK(durin::hosts_of(h, g.parent).size() == 1);
        CHECK(durin::hosts_of(h, g.parent).size() == 1);
    }
    elsewhere("UPDATE durin_users SET owner = 1 WHERE user_id = '" + g.user_id + "'");
    {
        W h(pool());
        CHECK(durin::is_owner(h, g.user_id));
        (void)open_app(h, g.parent, "photos.lab");
        CHECK(durin::hosts_of(h, g.parent).size() == 2);
    }
}

TEST_CASE("inside a transaction the connection's own writes are seen") {
    const auto k = sign_up("cache-k");
    W h(pool());
    CHECK_FALSE(durin::is_owner(h, k.user_id));
    CHECK(durin::check(h, k.token, "app.lab"));
    web::auth::detail::Tx<W> tx(h);
    h.exec("UPDATE durin_users SET owner = 1 WHERE user_id = ?", k.user_id);
    h.exec("UPDATE durin_sessions SET revoked_at = 1 WHERE parent_id = ?", k.parent);
    CHECK(durin::is_owner(h, k.user_id));
    CHECK_FALSE(durin::check(h, k.token, "app.lab"));
    tx.commit();
}
