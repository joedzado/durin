#include <cstdlib>
#include <exception>
#include <format>
#include <revet/auth/passkeys.hpp>
#include <revet/auth/tokens.hpp>
#include <revet/auth/users.hpp>
#include <revet/csrf.hpp>
#include <revet/log.hpp>
#include <revet/web.hpp>
#include "durin.hpp"
#include "resources.hpp"

void site_init() {
    // /.durin/* answers on app hosts (Caddy routes it there). Those are GETs that must not plant Durin's
    // CSRF cookie on another app's host; everything else is the auth host's pages and takes CSRF.
    web::use([](const web::Request&, const web::Next& next) -> web::Response {
        auto resp = next();
        durin::secure_headers(resp);
        return resp;
    });
    web::use([](const web::Request& req, const web::Next& next) -> web::Response {
        if (req.path.path.starts_with("/.durin/")) return next();
        return web::csrf::middleware(req, next);
    });
    // Envoy ext_authz appends the original path to its check address: GET /.durin/verify/<path>. Revet
    // has no catch-all route yet, so the 404 handler answers those; the original host and path arrive
    // in X-Forwarded-Host and X-Forwarded-Uri, which Envoy fills in (see docs/proxies.md).
    // Error answers skip the middleware above, so they put the headers on themselves; and an exception
    // here would come out as a plain 404, so it is answered as on any route.
    web::on_error_page([](const web::Request&, web::Status status, std::string_view) -> web::Response {
        web::Response resp{.body = std::format("{} {}", status.code, status.text), .content_type = "text/plain", .status = status};
        durin::secure_headers(resp);
        return resp;
    });
    web::on_error(web::status::not_found, [](const web::Request& req) -> web::Response {
        if (!req.path.path.starts_with("/.durin/verify/")) return web::error_page(req, web::status::not_found);
        try {
            auto resp = durin::forward_auth(
                req, true, [] { return resources::main_db<db::Read>(); }, [] { return resources::main_db<db::Write>(); });
            durin::secure_headers(resp);
            return resp;
        } catch (const std::exception& e) {
            log::error("durin: forward auth failed: {}", e.what());
            return web::error_page(req, web::status::internal_error);
        }
    });
    web::config::secure_cookies(true); // every page is https, and __Host- cookies need Secure

    auto h = resources::main_db<db::Write>();
    web::auth::create_schema(h);
    web::auth::tokens::create_schema(h);
    web::auth::passkeys::create_schema(h);
    durin::create_schema(h);

    const auto& s = durin::settings();
    if (s.domains.empty() || !durin::is_dns_name(s.auth_host)) throw web::StartupError("set DURIN_AUTH_HOST, like auth.example.com", 1);
    std::string domains;
    for (const auto& d : s.domains) {
        if (!durin::is_dns_name(d)) throw web::StartupError("DURIN_DOMAINS: not a domain: " + d, 1);
        domains += (domains.empty() ? "*." : ", *.") + d;
    }
    for (const auto& host : s.cert_hosts) {
        if (host != s.auth_host && !durin::is_app_host(host)) throw web::StartupError("DURIN_CERT_HOSTS: not an app host: " + host, 1);
    }
    auto& pk = web::auth::passkeys::config();
    pk.rp_name = "Durin";
    pk.rp.rp_id = s.auth_host;
    pk.rp.origins = {"https://" + s.auth_host};
    pk.rp.require_user_verification = true;
    pk.app_link_paths.clear();
    log::info("durin: auth host {}, app hosts {}, {} account(s)", s.auth_host, domains, durin::user_count(h));
}
