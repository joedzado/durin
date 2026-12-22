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
        const auto p = "/tmp/durin_test_" + std::to_string(seq++) + ".db";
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

// A request as a trusted proxy on this machine would forward it.
auto proxied(const std::string& host, const std::string& uri, const std::string& token = "") -> web::Request {
    web::Request req;
    req.peer_ip = "127.0.0.1";
    req.headers.data["host"] = "127.0.0.1:3130";
    req.headers.data["x-forwarded-host"] = host;
    req.headers.data["x-forwarded-uri"] = uri;
    if (!token.empty()) req.cookies.data[std::string(durin::cookie_name)] = token;
    return req;
}

// A request as nginx's auth_request would send it.
auto asked_url(const std::string& url) -> web::Request {
    web::Request req;
    req.headers.data["host"] = "127.0.0.1:3130";
    req.headers.data["x-original-url"] = url;
    return req;
}

} // namespace

TEST_CASE("app hosts are DNS names under one of its domains, never the auth host") {
    const auto s = settings();
    CHECK(durin::is_app_host("a.example.test", s));
    CHECK(durin::is_app_host("a.b-c.example.test", s));
    CHECK(durin::is_app_host("photos.lab", s)); // a second domain, here a private TLD
    CHECK_FALSE(durin::is_app_host("lab", s));
    CHECK_FALSE(durin::is_app_host("photoslab", s));
    CHECK_FALSE(durin::is_app_host("photos.lab.evil.com", s));
    CHECK_FALSE(durin::is_app_host("evil.notlab", s));
    CHECK_FALSE(durin::is_app_host("auth.example.test", s));
    CHECK_FALSE(durin::is_app_host("example.test", s));
    CHECK_FALSE(durin::is_app_host(".example.test", s));
    CHECK_FALSE(durin::is_app_host("evil.com", s));
    CHECK_FALSE(durin::is_app_host("a.example.test.evil.com", s));
    CHECK_FALSE(durin::is_app_host("-a.example.test", s));
    CHECK_FALSE(durin::is_app_host("a..example.test", s));
    CHECK_FALSE(durin::is_app_host("A.example.test", s));
    CHECK_FALSE(durin::is_app_host("a b.example.test", s));
    CHECK_FALSE(durin::is_app_host("a:8443.example.test", s));
}

TEST_CASE("domains come from the auth host and DURIN_DOMAINS") {
    CHECK(durin::settings().domains == std::vector<std::string>{"example.test", "lab", "other.test"});
}

TEST_CASE("local paths keep the browser on its own host") {
    CHECK(durin::is_local_path("/"));
    CHECK(durin::is_local_path("/a/b?c=d"));
    CHECK_FALSE(durin::is_local_path(""));
    CHECK_FALSE(durin::is_local_path("a/b"));
    CHECK_FALSE(durin::is_local_path("//evil.com"));
    CHECK_FALSE(durin::is_local_path("/\\evil.com"));
    CHECK_FALSE(durin::is_local_path("/a\nb"));
    CHECK_FALSE(durin::is_local_path(std::string("/a") + char(0x7f)));
    CHECK_FALSE(durin::is_local_path("https://evil.com"));
}

TEST_CASE("a sign-in return address is an https app host or nothing") {
    const auto s = settings();
    const auto ok = durin::parse_target("https://a.example.test/p?q=1", s);
    REQUIRE(ok);
    CHECK(ok->host == "a.example.test");
    CHECK(ok->path == "/p?q=1");
    CHECK(durin::parse_target("https://a.example.test", s)->path == "/");
    CHECK(durin::parse_target("https://a.example.test:443/x", s)->host == "a.example.test");
    CHECK(durin::parse_target("https://photos.lab/x", s)->host == "photos.lab");
    CHECK(durin::parse_target("https://A.EXAMPLE.TEST/x", s)->host == "a.example.test");

    for (const char* bad : {"http://a.example.test/", "https://auth.example.test/", "https://evil.com/", "https://a.example.test@evil.com/",
                            "https://a.example.test\\@evil.com/", "https://a.example.test:8443/", "https://a.example.test//evil.com",
                            "//a.example.test/", "javascript:alert(1)", "", "/relative", "https://example.test/"}) {
        CHECK_FALSE(durin::parse_target(bad, s));
    }
}

TEST_CASE("each forward-auth endpoint reads only its own headers") {
    auto req = proxied("a.example.test:8443", "/p?q=1");
    req.headers.data["x-original-url"] = "https://b.example.test:8443/other?x=1";
    CHECK(durin::original_forwarded(req).host == "a.example.test");
    CHECK(durin::original_forwarded(req).path == "/p?q=1");
    CHECK(durin::original_url(req).host == "b.example.test");
    CHECK(durin::original_url(req).path == "/other?x=1");
    CHECK(durin::request_host(req) == "127.0.0.1"); // pages and the callback go by Host alone

    req.headers.data["x-original-url"] = "https://b.example.test";
    CHECK(durin::original_url(req).path == "/");
    for (const char* bad : {"", "b.example.test/x", "https://b.example.test@evil.com/"}) {
        req.headers.data["x-original-url"] = bad;
        CHECK(durin::original_url(req).host.empty());
    }
}

TEST_CASE("names are lower-case labels that are safe as a header value") {
    CHECK(durin::valid_name("joe"));
    CHECK(durin::valid_name("a.b_c-d9"));
    CHECK_FALSE(durin::valid_name(""));
    CHECK_FALSE(durin::valid_name("Joe"));
    CHECK_FALSE(durin::valid_name("a b"));
    CHECK_FALSE(durin::valid_name("a\r\nx"));
    CHECK_FALSE(durin::valid_name(std::string(33, 'a')));
    CHECK(durin::valid_name(std::string(32, 'a')));
}

TEST_CASE("a sign-in ends after idle time, after the maximum, and not at all for others' hosts") {
    Fixture f;
    W h(f.pool);
    const auto s = settings();
    const auto uid = make_user(h, "ann", true);
    const long long t = 1'000'000;

    const auto in = durin::sign_in(h, uid, false, s, t);
    REQUIRE(durin::check(h, in.token, "auth.example.test", s, t + 10));
    CHECK_FALSE(durin::check(h, in.token, "a.example.test", s, t + 10)); // a cookie is for one host
    CHECK_FALSE(durin::check(h, "nonsense", "auth.example.test", s, t + 10));
    CHECK_FALSE(durin::check(h, "", "auth.example.test", s, t + 10));

    // Activity keeps it alive; silence does not.
    REQUIRE(durin::check(h, in.token, "auth.example.test", s, t + 250));
    REQUIRE(durin::check(h, in.token, "auth.example.test", s, t + 500));
    CHECK_FALSE(durin::check(h, in.token, "auth.example.test", s, t + 500 + s.idle_seconds + 1));

    const auto busy = durin::sign_in(h, uid, false, s, t);
    long long at = t;
    while (at + 200 < t + s.max_seconds) {
        at += 200;
        REQUIRE(durin::check(h, busy.token, "auth.example.test", s, at));
    }
    CHECK_FALSE(durin::check(h, busy.token, "auth.example.test", s, t + s.max_seconds + 1));

    const auto kept = durin::sign_in(h, uid, true, s, t);
    CHECK(durin::check(h, kept.token, "auth.example.test", s, t + 3 * 86400));
    CHECK_FALSE(durin::check(h, kept.token, "auth.example.test", s, t + s.remember_seconds + 1));
}

TEST_CASE("a one-time code opens one host once, in one browser, then its session follows the sign-in") {
    Fixture h0;
    W h(h0.pool);
    const auto s = settings();
    const auto uid = make_user(h, "ann", true);
    const long long t = 2'000'000;
    const auto in = durin::sign_in(h, uid, false, s, t);
    const std::string nonce = "this-browsers-nonce";
    const auto bound = durin::hash(nonce);

    const auto code = durin::mint_code(h, in.session_id, "a.example.test", bound, s, t);
    const auto got = durin::redeem_code(h, code, "a.example.test", nonce, s, t + 5);
    REQUIRE(got);
    CHECK(durin::check(h, got->started.token, "a.example.test", s, t + 6));
    CHECK_FALSE(durin::check(h, got->started.token, "auth.example.test", s, t + 6)); // not valid on the auth host
    CHECK_FALSE(durin::check(h, got->started.token, "b.example.test", s, t + 6));
    CHECK_FALSE(durin::redeem_code(h, code, "a.example.test", nonce, s, t + 7)); // single use

    const auto wrong = durin::mint_code(h, in.session_id, "a.example.test", bound, s, t);
    CHECK_FALSE(durin::redeem_code(h, wrong, "b.example.test", nonce, s, t + 1)); // bound to its host
    CHECK_FALSE(durin::redeem_code(h, wrong, "a.example.test", nonce, s, t + 2)); // and spent by the attempt

    // A code made for someone else's browser signs nobody else in, however it got there.
    const auto theirs = durin::mint_code(h, in.session_id, "a.example.test", durin::hash("attackers-nonce"), s, t);
    CHECK_FALSE(durin::redeem_code(h, theirs, "a.example.test", nonce, s, t + 1));
    const auto nothing = durin::mint_code(h, in.session_id, "a.example.test", bound, s, t);
    CHECK_FALSE(durin::redeem_code(h, nothing, "a.example.test", "", s, t + 1)); // a browser with no nonce cookie
    const auto spent = durin::mint_code(h, in.session_id, "a.example.test", bound, s, t);
    CHECK_FALSE(durin::redeem_code(h, spent, "a.example.test", "guess", s, t + 1));
    CHECK_FALSE(durin::redeem_code(h, spent, "a.example.test", nonce, s, t + 2)); // the wrong try spent it
    const auto unbound = durin::mint_code(h, in.session_id, "a.example.test", "", s, t);
    CHECK_FALSE(durin::redeem_code(h, unbound, "a.example.test", nonce, s, t + 1));

    const auto late = durin::mint_code(h, in.session_id, "a.example.test", bound, s, t);
    CHECK_FALSE(durin::redeem_code(h, late, "a.example.test", nonce, s, t + s.code_seconds + 1));
    CHECK_FALSE(durin::redeem_code(h, "", "a.example.test", nonce, s, t));
    CHECK_FALSE(durin::redeem_code(h, "made-up", "a.example.test", nonce, s, t));

    const auto hosts = durin::hosts_of(h, in.session_id);
    REQUIRE(hosts.size() == 1);
    CHECK(hosts[0].host == "a.example.test");

    durin::sign_out(h, in.session_id, t + 20);
    CHECK_FALSE(durin::check(h, got->started.token, "a.example.test", s, t + 21));
    CHECK_FALSE(durin::check(h, in.token, "auth.example.test", s, t + 21));
    const auto dead = durin::mint_code(h, in.session_id, "a.example.test", bound, s, t + 22);
    CHECK_FALSE(durin::redeem_code(h, dead, "a.example.test", nonce, s, t + 23)); // nothing to open under a signed-out sign-in
}

TEST_CASE("a nonce hash is 64 lower-case hex digits") {
    CHECK(durin::is_nonce_hash(durin::hash("x")));
    CHECK_FALSE(durin::is_nonce_hash(""));
    CHECK_FALSE(durin::is_nonce_hash(std::string(63, 'a')));
    CHECK_FALSE(durin::is_nonce_hash(std::string(65, 'a')));
    CHECK_FALSE(durin::is_nonce_hash(std::string(64, 'A')));
    CHECK_FALSE(durin::is_nonce_hash(std::string(63, 'a') + "g"));
}

TEST_CASE("signing out everywhere ends every sign-in of that user only") {
    Fixture f;
    W h(f.pool);
    const auto s = settings();
    const auto ann = make_user(h, "ann", true);
    const auto bob = make_user(h, "bob", false);
    const long long t = 3'000'000;
    const auto a1 = durin::sign_in(h, ann, true, s, t);
    const auto a2 = durin::sign_in(h, ann, true, s, t);
    const auto b1 = durin::sign_in(h, bob, true, s, t);

    durin::sign_out_everywhere(h, ann, t + 1);
    CHECK_FALSE(durin::check(h, a1.token, "auth.example.test", s, t + 2));
    CHECK_FALSE(durin::check(h, a2.token, "auth.example.test", s, t + 2));
    CHECK(durin::check(h, b1.token, "auth.example.test", s, t + 2));
}

TEST_CASE("an invite makes one account, once, for a week, and is stored hashed") {
    Fixture f;
    W h(f.pool);
    const auto s = settings();
    const auto owner = make_user(h, "ann", true);
    const long long t = 4'000'000;

    const auto code = durin::mint_invite(h, owner, s, t);
    CHECK(durin::invite_ok(h, code, t + 1));
    CHECK(h.scalar<long long>("SELECT COUNT(*) FROM durin_invites WHERE code_hash = ?", code).value_or(-1) == 0);
    CHECK(durin::open_invites(h, t + 1).size() == 1);
    CHECK(durin::take_invite(h, code, t + 2)->link == durin::Link::member);
    CHECK_FALSE(durin::take_invite(h, code, t + 3));
    CHECK_FALSE(durin::invite_ok(h, code, t + 3));

    const auto old = durin::mint_invite(h, owner, s, t);
    CHECK(durin::invite_ok(h, old, t + s.invite_seconds - 1));
    CHECK_FALSE(durin::invite_ok(h, old, t + s.invite_seconds + 1));
    CHECK_FALSE(durin::take_invite(h, old, t + s.invite_seconds + 1));

    const auto cancelled = durin::mint_invite(h, owner, s, t);
    const auto open = durin::open_invites(h, t + 1);
    REQUIRE_FALSE(open.empty());
    for (const auto& i : open) durin::revoke_invite(h, i.id);
    CHECK_FALSE(durin::invite_ok(h, cancelled, t + 1));

    CHECK_FALSE(durin::invite_ok(h, "", t));
    CHECK_FALSE(durin::invite_ok(h, "guess", t));
    CHECK_FALSE(durin::invite_ok(h, std::string(200, 'a'), t));
}

TEST_CASE("owners are counted, listed first, and cannot be removed; anyone else can") {
    Fixture f;
    W h(f.pool);
    const auto s = settings();
    CHECK(durin::owner_count(h) == 0);
    const auto bob = make_user(h, "bob", false);
    CHECK(durin::owner_count(h) == 0); // an ordinary account is not an owner
    const auto ann = make_user(h, "ann", true);
    CHECK(durin::owner_count(h) == 1);
    CHECK(durin::is_owner(h, ann));
    CHECK_FALSE(durin::is_owner(h, bob));
    CHECK(durin::name_taken(h, "bob"));
    CHECK_FALSE(durin::add_user(h, bob, "bob", false)); // a name is used once

    const auto people = durin::people(h);
    REQUIRE(people.size() == 2);
    CHECK(people[0].name == "ann");
    CHECK(people[0].owner);

    const long long t = 5'000'000;
    const auto in = durin::sign_in(h, bob, true, s, t);
    const auto code = durin::mint_invite(h, bob, s, t);
    CHECK_FALSE(durin::remove_person(h, ann, false, t));
    CHECK_FALSE(durin::remove_person(h, ann, true, t));
    CHECK(durin::remove_person(h, bob, false, t + 1));
    CHECK_FALSE(durin::check(h, in.token, "auth.example.test", s, t + 2));
    CHECK(durin::name_of(h, bob).empty());
    CHECK_FALSE(durin::invite_ok(h, code, t + 2)); // a removed person's invites go with them
    CHECK(durin::user_count(h) == 1);
    CHECK_FALSE(durin::remove_person(h, "no-such-user", false, t));

    // A second owner cannot be removed from the web (allow_owner=false), only from CLI (allow_owner=true),
    // cascading passkeys, sessions, codes and invites; removing the last owner is always refused.
    const auto pat = make_user(h, "pat", true);
    CHECK(durin::owner_count(h) == 2);
    CHECK(durin::id_of(h, "Pat") == pat);
    CHECK_FALSE(durin::remove_person(h, pat, false, t + 3));

    h.exec("INSERT INTO auth_passkeys (credential_id, user_id, public_key, sign_count, backup_eligible, backup_state, label, created_at, last_used_at)"
           " VALUES (?, ?, ?, 0, 0, 0, ?, ?, ?)",
           std::string("cred-pat"), pat, std::string("pk"), std::string("Key"), t + 3, t + 3);
    const auto pat_in = durin::sign_in(h, pat, true, s, t + 3);
    const auto pat_code = durin::mint_code(h, pat_in.session_id, "a.example.test", durin::hash("n"), s, t + 3);
    const auto pat_inv = durin::mint_invite(h, pat, s, t + 3);

    CHECK(durin::remove_person(h, pat, true, t + 4));
    CHECK(durin::owner_count(h) == 1);
    CHECK_FALSE(durin::id_of(h, "pat").has_value());
    CHECK_FALSE(durin::check(h, pat_in.token, "auth.example.test", s, t + 5));
    CHECK_FALSE(durin::redeem_code(h, pat_code, "a.example.test", "n", s, t + 5).has_value());
    CHECK_FALSE(durin::invite_ok(h, pat_inv, t + 5));
    CHECK(h.template scalar<long long>("SELECT COUNT(*) FROM auth_passkeys WHERE user_id = ?", pat).value_or(-1) == 0);
    CHECK(h.template scalar<long long>("SELECT COUNT(*) FROM durin_codes").value_or(-1) == 0);
    CHECK_FALSE(durin::remove_person(h, ann, true, t + 6)); // ann is the last owner again
}

TEST_CASE("forward auth: sign-in redirect, 401 for nginx, the user header, and nothing for other hosts") {
    Fixture f;
    W h(f.pool);
    const auto uid = make_user(h, "ann", true);

    const auto none = durin::verify(h, proxied("a.example.test", "/p?q=1"), true);
    CHECK(none.status.code == 302);
    CHECK(none.location == "https://a.example.test/.durin/start?rd=%2Fp%3Fq%3D1"); // sign-in starts on the app host

    const auto no = durin::verify(h, asked_url("https://a.example.test/p"), false);
    CHECK(no.status.code == 401);
    CHECK(no.headers.get("Location") == "https://a.example.test/.durin/start?rd=%2Fp");

    const auto sneaky = durin::verify(h, proxied("a.example.test", "//evil.com"), true);
    CHECK(sneaky.location == "https://a.example.test/.durin/start?rd=%2F"); // a bad path becomes "/"

    CHECK(durin::verify(h, proxied("evil.com", "/"), true).status.code == 403);
    CHECK(durin::verify(h, proxied("auth.example.test", "/"), true).status.code == 403); // the auth host is never gated
    CHECK(durin::verify(h, proxied("example.test", "/"), true).status.code == 403);

    // The other style's headers do not count, and no header means no host: refused.
    CHECK(durin::verify(h, proxied("a.example.test", "/"), false).status.code == 403);
    CHECK(durin::verify(h, asked_url("https://a.example.test/"), true).status.code == 403);

    const auto in = durin::sign_in(h, uid, false);
    const auto code = durin::mint_code(h, in.session_id, "a.example.test", durin::hash("n"));
    const auto got = durin::redeem_code(h, code, "a.example.test", "n");
    REQUIRE(got);
    const auto ok = durin::verify(h, proxied("a.example.test", "/p", got->started.token), true);
    CHECK(ok.status.code == 200);
    CHECK(ok.headers.get("Remote-User") == "ann");
    CHECK(durin::verify(h, proxied("b.example.test", "/p", got->started.token), true).status.code == 302); // a cookie is for one host
    CHECK(durin::verify(h, proxied("a.example.test", "/p", in.token), true).status.code == 302);            // the auth-host cookie is not an app cookie

    durin::sign_out(h, in.session_id);
    CHECK(durin::verify(h, proxied("a.example.test", "/p", got->started.token), true).status.code == 302);
}

TEST_CASE("on-demand certificates stay open on a private suffix") {
    auto s = settings();
    CHECK(durin::ask_allowed("auth.example.test", s));
    CHECK(durin::ask_allowed("photos.lab", s));
    CHECK_FALSE(durin::ask_allowed("photos.example.test", s));
    CHECK_FALSE(durin::ask_allowed("evil.com", s));
    s.cert_hosts = {"photos.example.test"};
    CHECK(durin::ask_allowed("photos.example.test", s));
    CHECK_FALSE(durin::ask_allowed("other.example.test", s));
    CHECK_FALSE(durin::ask_allowed("photos.lab", s));
    CHECK(durin::ask_allowed("auth.example.test", s));
}

TEST_CASE("a taken name does not burn the invite") {
    Fixture f;
    W h(f.pool);
    const auto s = settings();
    const auto owner = make_user(h, "ann", true);
    const long long t = 7'000'000;
    const auto code = durin::mint_invite(h, owner, s, t);
    const auto bob = web::auth::find_or_create_user(h, "test", "bob-subject");
    const auto made = durin::claim_account(h, code, bob, "bob", t + 1);
    CHECK(made.first == durin::Claim::made);
    CHECK(made.second == durin::Link::member);
    CHECK_FALSE(durin::invite_ok(h, code, t + 1));

    const auto again = durin::mint_invite(h, owner, s, t);
    const auto other = web::auth::find_or_create_user(h, "test", "other-subject");
    const auto taken = durin::claim_account(h, again, other, "bob", t + 2);
    CHECK(taken.first == durin::Claim::name_taken);
    CHECK_FALSE(taken.second);
    CHECK(durin::invite_ok(h, again, t + 2));
    const auto bad = durin::claim_account(h, "nope", other, "cara", t + 3);
    CHECK(bad.first == durin::Claim::invite_bad);
    CHECK_FALSE(bad.second);

    const auto owner_code = durin::mint_owner_link(h, s, t);
    const auto neu = web::auth::find_or_create_user(h, "test", "owner-subject");
    const auto owned = durin::claim_account(h, owner_code, neu, "pat", t + 4);
    CHECK(owned.first == durin::Claim::made);
    CHECK(owned.second == durin::Link::owner);
    CHECK(durin::is_owner(h, neu));
}

TEST_CASE("an owner link makes an owner, once, for an hour, and only the newest works") {
    Fixture f;
    W h(f.pool);
    const auto s = settings();
    const long long t = 6'000'000;
    const auto old = durin::mint_owner_link(h, s, t);
    const auto code = durin::mint_owner_link(h, s, t);
    CHECK_FALSE(durin::invite_ok(h, old, t + 1));
    CHECK(durin::invite_ok(h, code, t + 1));
    CHECK(durin::is_owner_link(h, code, t + 1));
    CHECK(durin::open_invites(h, t + 1).empty()); // not listed for anyone on the web
    CHECK(durin::take_invite(h, code, t + 2)->link == durin::Link::owner);
    CHECK_FALSE(durin::take_invite(h, code, t + 3));
    const auto late = durin::mint_owner_link(h, s, t);
    CHECK_FALSE(durin::take_invite(h, late, t + s.owner_link_seconds + 1));

    const auto ann = make_user(h, "ann", true); // an owner's own invites never make owners
    const auto invite = durin::mint_invite(h, ann, s, t);
    CHECK_FALSE(durin::is_owner_link(h, invite, t + 1));
    CHECK(durin::take_invite(h, invite, t + 1)->link == durin::Link::member);
}

TEST_CASE("signing out of an app ends that app's session only") {
    Fixture f;
    W h(f.pool);
    const auto s = settings();
    const auto ann = make_user(h, "ann", true);
    const long long t = 4'000'000;
    const auto in = durin::sign_in(h, ann, false, s, t);
    auto open = [&](const std::string& host) {
        const auto got =
            durin::redeem_code(h, durin::mint_code(h, in.session_id, host, durin::hash("n"), s, t), host, "n", s, t);
        REQUIRE(got);
        return got->started.token;
    };
    const auto a = open("a.example.test");
    const auto b = open("b.lab");

    CHECK_FALSE(durin::sign_out_app(h, a, "b.lab", t + 1));                 // a cookie speaks for its own host only
    CHECK_FALSE(durin::sign_out_app(h, in.token, "a.example.test", t + 1)); // the auth host's cookie is not an app's
    CHECK_FALSE(durin::sign_out_app(h, "", "a.example.test", t + 1));
    CHECK_FALSE(durin::sign_out_app(h, "made-up", "a.example.test", t + 1));
    CHECK(durin::check(h, a, "a.example.test", s, t + 2));

    CHECK(durin::sign_out_app(h, a, "a.example.test", t + 3));
    CHECK_FALSE(durin::check(h, a, "a.example.test", s, t + 4));
    CHECK(durin::check(h, b, "b.lab", s, t + 4));                    // other apps stay
    CHECK(durin::check(h, in.token, "auth.example.test", s, t + 4)); // and so does the sign-in
    const auto hosts = durin::hosts_of(h, in.session_id);
    REQUIRE(hosts.size() == 1);
    CHECK(hosts[0].host == "b.lab");

    // Signing in to the app again opens a new session under the same sign-in.
    const auto again = open("a.example.test");
    CHECK(durin::check(h, again, "a.example.test", s, t + 5));
}

TEST_CASE("\"Use another account\" goes back to the sign-in for the same app and browser, or home") {
    const auto n = durin::hash("x");
    CHECK(durin::sign_in_again("https://a.example.test/p?q=1", n) ==
          "/?rd=https%3A%2F%2Fa.example.test%2Fp%3Fq%3D1&n=" + n);
    CHECK_FALSE(durin::sign_in_again("https://evil.com/", n));
    CHECK_FALSE(durin::sign_in_again("https://auth.example.test/", n));
    CHECK_FALSE(durin::sign_in_again("https://a.example.test/", "short"));
    CHECK_FALSE(durin::sign_in_again("", ""));
}

TEST_CASE("an app's sign-out form must come from a page on that app's host") {
    auto post = [](std::initializer_list<std::pair<std::string, std::string>> headers) {
        web::Request req;
        req.headers.data["host"] = "a.example.test";
        for (const auto& [k, v] : headers) {
            req.headers.data[k] = v;
        }
        return durin::same_site_post(req, "a.example.test");
    };
    CHECK(post({{"origin", "https://a.example.test"}}));
    CHECK(post({{"origin", "https://A.Example.Test:443"}}));
    CHECK(post({{"sec-fetch-site", "same-origin"}, {"origin", "null"}})); // a no-referrer page
    CHECK(post({{"referer", "https://a.example.test/settings?x=1"}}));
    CHECK_FALSE(post({}));
    CHECK_FALSE(post({{"origin", "null"}}));
    CHECK_FALSE(post({{"origin", "https://evil.com"}}));
    CHECK_FALSE(post({{"origin", "https://b.example.test"}})); // another app is another site
    CHECK_FALSE(post({{"origin", "http://a.example.test"}}));
    CHECK_FALSE(post({{"origin", "https://a.example.test.evil.com"}}));
    CHECK_FALSE(post({{"referer", "https://a.example.test@evil.com/"}}));
    CHECK_FALSE(post({{"sec-fetch-site", "same-site"}, {"origin", "https://a.example.test"}}));
    CHECK_FALSE(post({{"sec-fetch-site", "cross-site"}, {"origin", "https://a.example.test"}}));
    CHECK_FALSE(post({{"origin", "https://evil.com"}, {"referer", "https://a.example.test/"}}));
}

TEST_CASE("an app is named by DURIN_APP_NAMES, else by its host's first label as it is") {
    auto s = settings();
    s.app_names = durin::app_names_from(
        " video=Video, Money = Finance ,home-assistant=Home Assistant,notes.lab=Lab Notes,broken,=x,y=");
    REQUIRE(s.app_names.size() == 4);
    CHECK(durin::app_name("video.example.test", s) == "Video");
    CHECK(durin::app_name("video.lab", s) == "Video");               // a label names it under every domain
    CHECK(durin::app_name("money.example.test", s) == "Finance"); // keys are lower-cased, names kept as written
    CHECK(durin::app_name("home-assistant.lab", s) == "Home Assistant");
    CHECK(durin::app_name("notes.lab", s) == "Lab Notes");      // a whole host wins
    CHECK(durin::app_name("notes.example.test", s) == "notes"); // unnamed: the label as it is, no capitals
    CHECK(durin::app_name("a.b.example.test", s) == "a");
    CHECK(durin::app_name("code.example.test") == "code"); // nothing set
    CHECK(durin::app_names_from("").empty());
}

TEST_CASE("only the browser opening /.durin/start starts a sign-in, and a nonce it holds is kept") {
    auto with = [](std::initializer_list<std::pair<std::string, std::string>> headers) {
        web::Request req;
        for (const auto& [k, v] : headers) {
            req.headers.data[k] = v;
        }
        return durin::opens_sign_in(req);
    };
    CHECK(with({{"sec-fetch-mode", "navigate"}, {"sec-fetch-dest", "document"}}));
    CHECK(with({}));                                    // a browser too old to say
    CHECK_FALSE(with({{"sec-fetch-mode", "cors"}}));    // fetch() or sendBeacon() from the app's page
    CHECK_FALSE(with({{"sec-fetch-mode", "no-cors"}})); // an image, a script
    CHECK_FALSE(with({{"sec-fetch-mode", "same-origin"}}));
    CHECK_FALSE(with({{"sec-fetch-mode", "navigate"}, {"sec-purpose", "prefetch"}}));
    CHECK_FALSE(with({{"sec-fetch-mode", "navigate"}, {"sec-purpose", "prefetch;prerender"}}));
    CHECK_FALSE(with({{"purpose", "prefetch"}}));

    const auto held = durin::random_token();
    CHECK(durin::start_nonce(held) == held);
    const auto fresh = durin::start_nonce("");
    CHECK(fresh.size() == 43);
    CHECK(fresh != durin::start_nonce(""));
    CHECK(durin::start_nonce("short") != "short");
    CHECK(durin::start_nonce(std::string(43, '!')) != std::string(43, '!'));
    CHECK(durin::start_nonce(std::string(44, 'a')).size() == 43);
}

TEST_CASE("minting a code clears the expired ones, found by an index") {
    Fixture f;
    W h(f.pool);
    const auto s = settings();
    const long long t = 8'000'000;
    const auto uid = web::auth::find_or_create_user(h, "test", "codes-subject");
    REQUIRE(durin::add_user(h, uid, "codes", false, t));
    const auto in = durin::sign_in(h, uid, true, s, t);
    for (int i = 0; i < 50; ++i) (void)durin::mint_code(h, in.session_id, "a.example.test", durin::hash("n"), s, t);
    const auto live = durin::mint_code(h, in.session_id, "a.example.test", durin::hash("n"), s, t + s.code_seconds - 1);
    CHECK(h.scalar<long long>("SELECT COUNT(*) FROM durin_codes").value_or(0) == 51); // none has expired yet
    (void)durin::mint_code(h, in.session_id, "a.example.test", durin::hash("n"), s, t + s.code_seconds);
    CHECK(h.scalar<long long>("SELECT COUNT(*) FROM durin_codes").value_or(0) == 2);
    CHECK(durin::redeem_code(h, live, "a.example.test", "n", s, t + s.code_seconds));

    std::string plan;
    for (auto& [id, parent, unused, detail] : h.query_as<long long, long long, long long, std::string>(
             "EXPLAIN QUERY PLAN DELETE FROM durin_codes WHERE expires_at <= 1")) {
        plan += detail;
    }
    CAPTURE(plan);
    CHECK(plan.contains("SEARCH"));
}

TEST_CASE("the hourly sweep removes sign-ups that never got a name, and nobody else") {
    Fixture f;
    W h(f.pool);
    const auto s = settings();
    const long long t = durin::now() + 40LL * 86400; // past any sweep another test made
    const auto real = web::auth::find_or_create_user(h, "test", "real-subject");
    REQUIRE(durin::add_user(h, real, "real", false, t));
    const auto stranded = web::auth::find_or_create_user(h, "passkey", "stranded-subject");
    const auto joining = web::auth::find_or_create_user(h, "passkey", "joining-subject");
    h.exec("UPDATE auth_users SET created_at = ? WHERE id <> ?", t - 7200, joining);
    h.exec("UPDATE auth_users SET created_at = ? WHERE id = ?", t - 10, joining); // another request is between its two steps
    (void)durin::sign_in(h, real, false, s, t);
    CHECK(web::auth::user_exists(h, real));
    CHECK(web::auth::user_exists(h, joining));
    CHECK_FALSE(web::auth::user_exists(h, stranded));
    CHECK_FALSE(web::auth::find_user(h, "passkey", "stranded-subject"));
}
