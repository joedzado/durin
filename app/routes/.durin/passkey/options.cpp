#include <revet/auth/limits.hpp>
#include <revet/auth/passkeys_http.hpp>
#include "durin.hpp"

// POST /.durin/passkey/options on an app host: a sign-in challenge for the passkey prompt on the app's own
// page (/.durin/signin.js). Its RP ID is the auth host's; the auth host lists this origin as related.
static auto render_post(const web::Request& req) -> web::Response {
    const auto host = durin::request_host(req);
    if (!durin::is_app_host(host)) return web::api::error(web::status::not_found, "not_found");
    if (!durin::same_site_post(req, host)) return web::api::error(web::status::forbidden, "forbidden");
    return web::auth::passkeys::http::login_options(req, [] { return resources::main_db<db::Write>(); });
}

static auto route_guards() -> std::vector<web::Middleware> {
    return web::auth::limits::anonymous();
}
