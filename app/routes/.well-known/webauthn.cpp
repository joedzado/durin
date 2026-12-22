#include <revet/json_write.hpp>
#include <revet/web.hpp>
#include "durin.hpp"

// GET /.well-known/webauthn on the auth host: the app origins that may use its passkeys (WebAuthn
// related origins), so an app's own page can ask for one (/.durin/signin.js).
static auto render_get(const web::Request& req) -> web::Response {
    if (durin::request_host(req) != durin::settings().auth_host) {
        return web::Response{.body = "not found", .content_type = "text/plain", .status = web::status::not_found};
    }
    auto h = resources::main_db<db::Read>();
    revet::json::Writer w;
    w.object().key("origins").array();
    for (const auto& origin : durin::related_origins(h)) w.value(origin);
    w.end().end();
    return web::Response{.body = std::move(w).str(), .content_type = "application/json"};
}
