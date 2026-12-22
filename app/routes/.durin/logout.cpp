#include <revet/web.hpp>
#include "durin.hpp"

// POST /.durin/logout on an app host: the app's own Sign out button. Ends this app's session only (the
// sign-in at the auth host and other apps stay, as with any "Sign in with" provider), clears the cookie,
// then back to the app's front page, which shows a signed-out visitor the app's own landing page.
// It takes no CSRF token (Durin plants no cookie on an app's host): the browser must say the form came
// from a page on this host.
static auto render_post(const web::Request& req) -> web::Response {
    const auto host = durin::request_host(req);
    if (!durin::is_app_host(host)) {
        return web::Response{.body = "not found", .content_type = "text/plain", .status = web::status::not_found};
    }
    if (!durin::same_site_post(req, host)) {
        return web::Response{.body = "sign out from this app's own page",
                             .content_type = "text/plain",
                             .status = web::status::forbidden};
    }
    {
        auto h = resources::main_db<db::Write>();
        durin::sign_out_app(h, req.cookies.get(durin::cookie_name), host);
    }
    auto resp = web::redirect("/", web::status::see_other);
    resp.cookies.data[std::string(durin::cookie_name)] = "";
    return resp;
}

// GET changes nothing: a link or a preloading browser must not sign anyone out.
static auto render_get(const web::Request&) -> web::Response {
    web::Response resp{
        .body = "sign out with a POST", .content_type = "text/plain", .status = web::status::method_not_allowed};
    resp.headers.data["Allow"] = "POST";
    return resp;
}
