#include <revet/auth/limits.hpp>
#include <revet/json.hpp>
#include <revet/log.hpp>
#include "durin.hpp"

// POST /.durin/passkey/finish on an app host: check the passkey answer given on this host's page, then
// open this app's session and set its cookie, as /.durin/callback does. 204, or 401 for any wrong answer.
// "remember": "0" for a sign-in that ends when idle; anything else keeps it (DURIN_REMEMBER_SECONDS).
static auto render_post(const web::Request& req) -> web::Response {
    const auto host = durin::request_host(req);
    if (!durin::is_app_host(host)) return web::api::error(web::status::not_found, "not_found");
    if (!durin::same_site_post(req, host)) return web::api::error(web::status::forbidden, "forbidden");
    std::string challenge_id, credential_id, client_data, auth_data, signature, handle;
    bool remember = true;
    try {
        revet::json::Document doc(req.raw_body);
        auto root = doc.root();
        challenge_id = root.get("challenge_id", "");
        credential_id = root.get("credential_id", "");
        client_data = root.get("client_data_json", "");
        auth_data = root.get("authenticator_data", "");
        signature = root.get("signature", "");
        handle = root.get("user_handle", "");
        remember = root.get("remember", "1") != "0";
    } catch (const std::exception&) {
        return web::api::error(web::status::bad_request, "bad_request");
    }

    auto h = resources::main_db<db::Write>();
    const auto in = durin::finish_app_login(h, host, challenge_id, credential_id, client_data, auth_data, signature, handle);
    if (!in) {
        log::warn("durin: passkey sign-in at {} refused (kind {})", host, static_cast<int>(in.error().kind));
        return web::api::error(web::status::unauthorized, "login_failed");
    }
    const auto name = durin::name_of(h, in->user_id);
    if (name.empty()) return web::api::error(web::status::unauthorized, "login_failed");
    if (!durin::allowed(h, in->user_id, host)) {
        log::info("durin: {} has no access to {}", name, host);
        return web::api::error(web::status::forbidden, "no_access");
    }
    const auto got = durin::sign_in_app(h, in->user_id, host, remember);
    log::info("durin: {} signed in at {}{}", name, host, remember ? " (remembered)" : "");
    web::Response resp{.body = "", .content_type = "text/plain", .status = web::status::no_content};
    durin::set_cookie(resp, got.started.token, got.remember, got.expires_at - durin::now());
    return resp;
}

static auto route_guards() -> std::vector<web::Middleware> {
    return web::auth::limits::anonymous();
}
