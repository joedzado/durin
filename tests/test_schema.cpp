// Schema upgrades: a database made by an older Durin opens, and a second start changes nothing.
#include <catch2/catch_test_macros.hpp>
#include <cstdio>
#include <cstdlib>
#include <revet/auth/passkeys.hpp>
#include <revet/auth/tokens.hpp>
#include <revet/auth/users.hpp>
#include <revet/db/sqlite.hpp>
#include <unistd.h>

#include "durin.hpp"

namespace {

using W = db::sqlite::Handle<db::Write>;

[[maybe_unused]] const int env_ready = [] {
    setenv("DURIN_AUTH_HOST", "auth.example.test", 1);
    setenv("DURIN_DOMAINS", "lab", 1);
    return 0;
}();

auto fresh_path() -> std::string {
    const auto p = "/tmp/durin_schema_test_" + std::to_string(::getpid()) + ".db";
    for (const char* suffix : {"", "-wal", "-shm"}) {
        (void)std::remove((p + suffix).c_str()); // gone already is fine
    }
    return p;
}

void framework_schema(W& w) {
    web::auth::create_schema(w);
    web::auth::tokens::create_schema(w);
    web::auth::passkeys::create_schema(w);
}

} // namespace

TEST_CASE("an older codes table is replaced by one keyed on the code alone") {
    const auto path = fresh_path();
    {
        db::sqlite::Pool pool(path, 1);
        W w(pool);
        framework_schema(w);
        // As Durin made it before: a rowid table with a key index.
        w.exec("CREATE TABLE durin_codes (code_hash TEXT PRIMARY KEY, parent_id TEXT NOT NULL, host TEXT NOT NULL,"
               " nonce_hash TEXT NOT NULL DEFAULT '', expires_at BIGINT NOT NULL)");
        w.exec("INSERT INTO durin_codes VALUES ('old', 'p', 'app.lab', '', 1)");
        durin::create_schema(w);
        const auto sql =
            w.template scalar<std::string>("SELECT sql FROM sqlite_schema WHERE name = 'durin_codes'").value_or("");
        CHECK(sql.contains("WITHOUT ROWID"));
        CHECK(w.template scalar<long long>("SELECT COUNT(*) FROM durin_codes").value_or(-1) == 0);

        // A second start keeps the table and what is in it.
        const auto id = web::auth::find_or_create_user(w, "test", "schema");
        REQUIRE(durin::add_user(w, id, "schema", false));
        const auto s = durin::sign_in(w, id, false);
        (void)durin::mint_code(w, s.session_id, "app.lab", durin::hash("n"));
        durin::create_schema(w);
        CHECK(w.template scalar<long long>("SELECT COUNT(*) FROM durin_codes").value_or(-1) == 1);
    }
    for (const char* suffix : {"", "-wal", "-shm"}) {
        (void)std::remove((path + suffix).c_str()); // gone already is fine
    }
}
