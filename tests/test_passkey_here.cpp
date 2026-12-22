// Passkey sign-in on an app's own page: the answer must come from that app's page and the auth host's
// RP ID, on a fresh challenge from this server, for a known passkey; then it opens that app only. And the
// related origins the auth host lists for it.
#include <atomic>
#include <catch2/catch_test_macros.hpp>
#include <cstdio>
#include <cstdlib>
#include <revet/auth/passkeys.hpp>
#include <revet/auth/tokens.hpp>
#include <revet/auth/users.hpp>
#include <revet/db/sqlite.hpp>
#include <revet/json.hpp>

#include "durin.hpp"
#include "webauthn_soft_authenticator.hpp"

namespace {

namespace pk = web::auth::passkeys;
namespace wa = web::webauthn;
using W = db::sqlite::Handle<db::Write>;
using Kind = pk::Failure::Kind;

[[maybe_unused]] const int env_ready = [] {
    setenv("DURIN_AUTH_HOST", "auth.example.test", 1);
    setenv("DURIN_DOMAINS", "lab", 1);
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
        const auto p = "/tmp/durin_pkhere_" + std::to_string(seq++) + ".db";
        for (const char* suffix : {"", "-wal", "-shm"}) std::remove((p + suffix).c_str());
        return p;
    }
    Fixture() : path(unique_path()), pool(path, 2) {
        auto& c = pk::config();
        c.rp = {.rp_id = "auth.example.test", .origins = {"https://auth.example.test"}, .require_user_verification = true};
        W w(pool);
        web::auth::create_schema(w);
        web::auth::tokens::create_schema(w);
        pk::create_schema(w);
        durin::create_schema(w);
    }
    ~Fixture() {
        for (const char* suffix : {"", "-wal", "-shm"}) std::remove((path + suffix).c_str());
    }
    Fixture(const Fixture&) = delete;
    auto operator=(const Fixture&) -> Fixture& = delete;
};

auto b64(const std::string& raw) -> std::string {
    return wa::base64url_encode(raw);
}

auto challenge_of(const pk::Options& o) -> std::string {
    revet::json::Document doc(o.options_json);
    return *wa::base64url_decode(static_cast<std::string>(doc.at("challenge")));
}

// A passkey made at the auth host, as every Durin passkey is, and its account.
auto enrol(W& w, soft::Authenticator& a, const std::string& name) -> std::string {
    a.rp_id = "auth.example.test";
    a.origin = "https://auth.example.test";
    const auto opts = pk::begin_registration(w, std::nullopt, name);
    REQUIRE(opts.has_value());
    const auto r = a.registration(challenge_of(*opts));
    const auto reg = pk::finish_registration(w, opts->challenge_id, b64(r.client_data_json), b64(r.attestation_object), "test",
                                             pk::Expect::new_account());
    REQUIRE(reg.has_value());
    REQUIRE(durin::add_user(w, reg->user_id, name, true)); // an owner: may use every app
    return reg->user_id;
}

struct Answer {
    std::string challenge_id;
    soft::Assertion a;
};

// The prompt on `page`'s page: options from this server, the authenticator's answer.
auto answer_on(W& w, soft::Authenticator& a, const std::string& page, soft::Tweaks t = {}) -> Answer {
    const auto opts = pk::begin_login(w);
    REQUIRE(opts.options_json.contains(R"("rpId":"auth.example.test")"));
    if (t.origin.empty()) t.origin = "https://" + page;
    return {opts.challenge_id, a.assertion(challenge_of(opts), t)};
}

auto finish_at(W& w, const std::string& host, const soft::Authenticator& a, const Answer& ans) {
    return durin::finish_app_login(w, host, ans.challenge_id, b64(a.credential_id), b64(ans.a.client_data_json),
                                   b64(ans.a.authenticator_data), b64(ans.a.signature), "", settings());
}

auto failed(const auto& r, Kind k) -> bool {
    return !r.has_value() && r.error().kind == k;
}

} // namespace

TEST_CASE("a passkey answer on an app's page opens that app, and only that app") {
    Fixture fx;
    W w(fx.pool);
    soft::Authenticator a;
    const auto alice = enrol(w, a, "alice");

    const auto in = finish_at(w, "app.example.test", a, answer_on(w, a, "app.example.test"));
    REQUIRE(in.has_value());
    CHECK(in->user_id == alice);

    const auto s = settings();
    const auto got = durin::sign_in_app(w, in->user_id, "app.example.test", true, s);
    CHECK(got.remember);
    const auto who = durin::check(w, got.started.token, "app.example.test", s);
    REQUIRE(who.has_value());
    CHECK(who->name == "alice");
    CHECK(who->parent_id != who->session_id);
    CHECK_FALSE(durin::check(w, got.started.token, "photos.lab", s).has_value());
    CHECK_FALSE(durin::check(w, got.started.token, "auth.example.test", s).has_value());

    // The app's own sign-out ends it; signing out everywhere would too.
    CHECK(durin::sign_out_app(w, got.started.token, "app.example.test"));
    CHECK_FALSE(durin::check(w, got.started.token, "app.example.test", s).has_value());
    const auto again = durin::sign_in_app(w, alice, "app.example.test", false, s);
    CHECK_FALSE(again.remember);
    durin::sign_out_everywhere(w, alice);
    CHECK_FALSE(durin::check(w, again.started.token, "app.example.test", s).has_value());
}

TEST_CASE("an answer given on another page is refused") {
    Fixture fx;
    W w(fx.pool);
    soft::Authenticator a;
    enrol(w, a, "alice");

    // Made on photos.lab's page, sent to app.example.test.
    const auto other = finish_at(w, "app.example.test", a, answer_on(w, a, "photos.lab"));
    REQUIRE(failed(other, Kind::verification_failed));
    CHECK(other.error().detail == wa::Error::wrong_origin);
    // Made on the auth host's own page.
    CHECK(failed(finish_at(w, "app.example.test", a, answer_on(w, a, "auth.example.test")), Kind::verification_failed));
    // Plain http.
    CHECK(failed(finish_at(w, "app.example.test", a, answer_on(w, a, "x", {.origin = "http://app.example.test"})),
                 Kind::verification_failed));
    // Not an app host at all, even with a matching origin.
    CHECK(failed(finish_at(w, "evil.com", a, answer_on(w, a, "evil.com")), Kind::bad_request));
    CHECK(failed(finish_at(w, "auth.example.test", a, answer_on(w, a, "auth.example.test")), Kind::bad_request));
    // Another RP ID.
    const auto rp = finish_at(w, "app.example.test", a, answer_on(w, a, "app.example.test", {.rp_id = "app.example.test"}));
    REQUIRE(failed(rp, Kind::verification_failed));
    CHECK(rp.error().detail == wa::Error::wrong_rp_id);
}

TEST_CASE("the challenge must be this server's, unspent, and the passkey known") {
    Fixture fx;
    W w(fx.pool);
    soft::Authenticator a;
    enrol(w, a, "alice");

    // Signed over another challenge than the one named.
    const auto wrong = finish_at(w, "app.example.test", a,
                                 answer_on(w, a, "app.example.test", {.challenge_text = b64(std::string(32, 'x'))}));
    REQUIRE(failed(wrong, Kind::verification_failed));
    CHECK(wrong.error().detail == wa::Error::wrong_challenge);

    // A good answer works once; sent again, its challenge is spent.
    const auto good = answer_on(w, a, "app.example.test");
    CHECK(finish_at(w, "app.example.test", a, good).has_value());
    CHECK(failed(finish_at(w, "app.example.test", a, good), Kind::challenge_invalid));
    // An id this server never issued.
    auto made_up = answer_on(w, a, "app.example.test");
    made_up.challenge_id = std::string(32, '0');
    CHECK(failed(finish_at(w, "app.example.test", a, made_up), Kind::challenge_invalid));

    // A passkey nobody registered.
    soft::Authenticator stranger;
    stranger.rp_id = "auth.example.test";
    stranger.credential_id = std::string(32, '\x22');
    CHECK(failed(finish_at(w, "app.example.test", stranger, answer_on(w, stranger, "app.example.test")), Kind::unknown_credential));

    // An old counter (a cloned key): refused.
    CHECK(failed(finish_at(w, "app.example.test", a, answer_on(w, a, "app.example.test", {.sign_count = 1})),
                 Kind::verification_failed));
    // No user verification.
    CHECK(failed(finish_at(w, "app.example.test", a, answer_on(w, a, "app.example.test", {.flags = soft::UP})),
                 Kind::verification_failed));
}

TEST_CASE("the auth host lists app hosts that had a session as related origins, within the browsers' limit") {
    Fixture fx;
    W w(fx.pool);
    auto s = settings();
    s.domains = {"example.test", "tail1.ts.example", "lab"};
    s.cert_hosts = {"cert.example.test", "nope.com"};
    for (const auto* host : {"z.lab", "y.lab", "app.example.test", "a.tail1.ts.example", "x.lab", "w.lab", "b.example.test", "evil.com"}) {
        durin::note_app_host(w, host);
    }
    durin::note_app_host(w, "app.example.test"); // once is enough
    // the auth host's own domain first, then the other dotted one, then single-label hosts while sites remain (5).
    CHECK(durin::related_origins(w, s) ==
          std::vector<std::string>{"https://app.example.test", "https://b.example.test", "https://cert.example.test",
                                   "https://a.tail1.ts.example", "https://w.lab", "https://x.lab", "https://y.lab"});

    // A code redeemed at a host, or a sign-in on its page, adds it.
    Fixture fx2;
    W w2(fx2.pool);
    CHECK(durin::related_origins(w2, settings()).empty());
    soft::Authenticator a;
    const auto alice = enrol(w2, a, "alice");
    durin::sign_in_app(w2, alice, "photos.lab", true, settings());
    const auto parent = durin::sign_in(w2, alice, false, settings());
    const auto code = durin::mint_code(w2, parent.session_id, "app.example.test", durin::hash("nonce"), settings());
    REQUIRE(durin::redeem_code(w2, code, "app.example.test", "nonce", settings()).has_value());
    CHECK(durin::related_origins(w2, settings()) == std::vector<std::string>{"https://app.example.test", "https://photos.lab"});
}

TEST_CASE("app hosts with sessions from before are listed after an upgrade") {
    Fixture fx;
    W w(fx.pool);
    soft::Authenticator a;
    const auto alice = enrol(w, a, "alice");
    durin::sign_in_app(w, alice, "old.example.test", true, settings());
    w.exec("DELETE FROM durin_app_hosts");
    durin::create_schema(w);
    CHECK(durin::related_origins(w, settings()) == std::vector<std::string>{"https://old.example.test"});
}

TEST_CASE("an app host a signed-out visitor asks for is listed from then on") {
    Fixture fx;
    using R = db::sqlite::Handle<db::Read>;
    const auto ask = [&](const std::string& host) {
        web::Request req;
        req.headers.data["host"] = "127.0.0.1:3130";
        req.headers.data["x-forwarded-host"] = host;
        req.headers.data["x-forwarded-uri"] = "/";
        return durin::forward_auth(req, true, [&] { return R(fx.pool); }, [&] { return W(fx.pool); }).status.code;
    };
    CHECK(ask("landing.example.test") == 302);
    CHECK(ask("landing.example.test") == 302);
    CHECK(ask("evil.com") == 403);
    W w(fx.pool);
    CHECK(durin::related_origins(w, settings()) == std::vector<std::string>{"https://landing.example.test"});
}
