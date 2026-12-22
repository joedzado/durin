// Unit tests for Durin's core (src/durin.hpp) on a throwaway SQLite database. The browser test in
// tests/e2e covers the pages and the proxy handoff; these cover the rules.
#include <atomic>
#include <catch2/catch_test_macros.hpp>
#include <cstdio>
#include <cstdlib>
#include <revet/auth/passkeys.hpp>
#include <revet/auth/tokens.hpp>
#include <revet/auth/users.hpp>
#include <revet/db/sqlite.hpp>

#include "durin.hpp"

namespace {

using W = db::sqlite::Handle<db::Write>;

// The environment is read once, on first use: set it before any test runs.
[[maybe_unused]] const int env_ready = [] {
    setenv("DURIN_AUTH_HOST", "auth.example.test", 1);
    setenv("DURIN_DOMAINS", "Lab, other.test,", 1);
    return 0;
}();

auto settings() -> durin::Settings {
    durin::Settings s;
    s.auth_host = "auth.example.test";
    s.domains = {"example.test", "lab"};
    return s;
}

struct Fixture {
    std::string path;
    db::sqlite::Pool pool;
    static auto unique_path() -> std::string {
        static std::atomic<int> seq{0};
        const auto p = "/tmp/durin_access_" + std::to_string(seq++) + ".db";
        for (const char* suffix : {"", "-wal", "-shm"}) std::remove((p + suffix).c_str());
        return p;
    }
    Fixture() : path(unique_path()), pool(path, 2) {
        W w(pool);
        web::auth::create_schema(w);
        web::auth::tokens::create_schema(w);
        web::auth::passkeys::create_schema(w);
        durin::create_schema(w);
    }
    ~Fixture() {
        for (const char* suffix : {"", "-wal", "-shm"}) std::remove((path + suffix).c_str());
    }
    Fixture(const Fixture&) = delete;
    auto operator=(const Fixture&) -> Fixture& = delete;
};

auto make_user(W& h, const std::string& name, bool owner) -> std::string {
    const auto id = web::auth::find_or_create_user(h, "test", name);
    REQUIRE(durin::add_user(h, id, name, owner));
    return id;
}

} // namespace

// Invite-only: an account may use only the apps it was given; owners use every app.

TEST_CASE("an account opens only the apps it may use") {
    Fixture f;
    W h(f.pool);
    const auto s = settings();
    const auto owner = make_user(h, "olive", true);
    const auto bob = make_user(h, "bob", false);
    const long long t = 1'000'000;

    CHECK(durin::allowed(h, owner, "video.example.test"));
    CHECK_FALSE(durin::allowed(h, bob, "video.example.test"));

    const auto in = durin::sign_in_app(h, bob, "video.example.test", true, s, t);
    CHECK_FALSE(durin::check(h, in.started.token, "video.example.test", s, t + 1)); // a session, but no access

    REQUIRE(durin::grant(h, bob, "video"));
    CHECK(durin::allowed(h, bob, "video.example.test"));
    CHECK(durin::allowed(h, bob, "video.lab")); // the same app on another domain
    CHECK_FALSE(durin::allowed(h, bob, "plans.example.test"));
    CHECK(durin::check(h, in.started.token, "video.example.test", s, t + 2));

    durin::ungrant(h, bob, "video");
    CHECK_FALSE(durin::check(h, in.started.token, "video.example.test", s, t + 3)); // taken away at once

    const auto own = durin::sign_in_app(h, owner, "plans.example.test", true, s, t);
    CHECK(durin::check(h, own.started.token, "plans.example.test", s, t + 1));
}

TEST_CASE("grants take only app keys for real accounts") {
    Fixture f;
    W h(f.pool);
    const auto bob = make_user(h, "bob", false);
    CHECK_FALSE(durin::grant(h, bob, ""));
    CHECK_FALSE(durin::grant(h, bob, "a b"));
    CHECK_FALSE(durin::grant(h, bob, "x'--"));
    CHECK_FALSE(durin::grant(h, "nobody", "video"));
    CHECK(durin::grant(h, bob, "Video"));
    CHECK(durin::apps_of(h, bob) == std::vector<std::string>{"video"});
}

TEST_CASE("an invite's apps go to the account it makes") {
    Fixture f;
    W h(f.pool);
    const auto s = settings();
    const auto owner = make_user(h, "olive", true);
    const long long t = 1'000'000;
    const auto code = durin::mint_invite(h, owner, s, t, {"code", "git", "bad key"});
    REQUIRE(durin::open_invites(h, t).front().apps == "code,git");
    const auto id = web::auth::find_or_create_user(h, "test", "carol-subject");
    const auto [claim, link] = durin::claim_account(h, code, id, "carol", t + 1);
    REQUIRE(claim == durin::Claim::made);
    CHECK(durin::apps_of(h, id) == std::vector<std::string>{"code", "git"});
    CHECK(durin::allowed(h, id, "git.example.test"));
    CHECK_FALSE(durin::allowed(h, id, "video.example.test"));
}

TEST_CASE("turning access on keeps the apps each account already used") {
    const auto path = std::string("/tmp/durin_access_migrate.db");
    for (const char* suffix : {"", "-wal", "-shm"}) std::remove((path + suffix).c_str());
    {
        db::sqlite::Pool pool(path, 1);
        W h(pool);
        web::auth::create_schema(h);
        web::auth::tokens::create_schema(h);
        web::auth::passkeys::create_schema(h);
        durin::create_schema(h);
        const auto bob = make_user(h, "bob", false);
        durin::sign_in_app(h, bob, "code.example.test", true, settings(), 1'000'000);
        h.exec("DROP TABLE durin_access"); // as before this change
        durin::create_schema(h);
        CHECK(durin::apps_of(h, bob) == std::vector<std::string>{"code"});
        durin::ungrant(h, bob, "code");
        durin::create_schema(h); // later starts leave grants alone
        CHECK(durin::apps_of(h, bob).empty());
    }
    for (const char* suffix : {"", "-wal", "-shm"}) std::remove((path + suffix).c_str());
}

namespace {

// A database as it was before access per app: accounts and sessions, no durin_access.
struct Before : Fixture {
    std::string bob, cat;
    Before() {
        W h(pool);
        bob = make_user(h, "bob", false);
        cat = make_user(h, "cat", false);
        const auto olive = make_user(h, "olive", true);
        durin::sign_in_app(h, bob, "code.example.test", true, settings(), 1'000'000);
        durin::sign_in_app(h, olive, "wiki.lab", true, settings(), 1'000'000);
        h.exec("DROP TABLE durin_access");
    }
};

} // namespace

TEST_CASE("turning access on keeps an account whose sessions are long gone in every app") {
    Before f;
    W h(f.pool);
    durin::create_schema(h);
    CHECK(durin::apps_of(h, f.bob) == std::vector<std::string>{"code"});
    CHECK(durin::apps_of(h, f.cat) == std::vector<std::string>{"code", "wiki"}); // could open any app; nothing says which
}

TEST_CASE("a first start cut short while turning access on is done over by the next") {
    Before f;
    W h(f.pool);
    sqlite3_set_authorizer(
        h.native(),
        [](void*, int action, const char* table, const char*, const char*, const char*) -> int {
            return action == SQLITE_INSERT && std::string_view(table) == "durin_access" ? SQLITE_DENY : SQLITE_OK;
        },
        nullptr);
    CHECK_THROWS(durin::create_schema(h));
    sqlite3_set_authorizer(h.native(), nullptr, nullptr);
    durin::create_schema(h);
    CHECK(durin::apps_of(h, f.bob) == std::vector<std::string>{"code"});
}

TEST_CASE("the apps an owner can hand out come from the configured names, one per app") {
    auto s = settings();
    s.app_names = {{"git", "Code"}, {"code", "Code"}, {"video", "Video"}, {"money", "Finance"}, {"finance", "Finance"}, {"bad key", "X"}};
    const auto apps = durin::named_apps(s);
    REQUIRE(apps.size() == 3);
    CHECK(apps[0].name == "Code");
    CHECK(apps[0].joined() == "git.code");
    // With names set, hosts people opened add nothing; what an account has beyond them still shows for it.
    Fixture f;
    W h(f.pool);
    durin::note_app_host(h, "old.example.test");
    CHECK(durin::apps_on_offer(h, s).size() == 3);
    const auto shown = durin::with_granted(apps, {"code", "old"});
    REQUIRE(shown.size() == 4);
    CHECK(shown.back().joined() == "old");
    CHECK(durin::split_keys("git.code") == std::vector<std::string>{"git", "code"});
    CHECK(durin::split_keys("x'y.ok") == std::vector<std::string>{"ok"});
}
