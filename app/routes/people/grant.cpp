#include <revet/log.hpp>
#include <revet/web.hpp>
#include "durin.hpp"

// POST /people/grant {user_id, app} (owners): let an account use one more app.
static auto render_post(const web::Request& req) -> web::Response {
    std::string owner_id;
    {
        auto h = resources::main_db<db::Write>();
        const auto who = durin::owner_session(h, req);
        if (!who) return web::Response{.body = "owners only", .content_type = "text/plain", .status = web::status::forbidden};
        owner_id = who->user_id;
        const auto target = req.form.get("user_id");
        const auto app = req.form.get("app");
        for (const auto& k : durin::split_keys(app)) durin::grant(h, target, k);
        if (!durin::name_of(h, target).empty()) log::info("durin: {} let {} use {}", who->name, durin::name_of(h, target), app);
    }
    return web::to_response(owner_panel(owner_id, ""));
}
