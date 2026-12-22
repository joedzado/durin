#include <revet/log.hpp>
#include <revet/web.hpp>
#include "durin.hpp"

// POST /people/invite {app_<key>=1 ...} (owners): a one-use link for one new account, who may use the
// apps ticked. The link is shown once.
static auto render_post(const web::Request& req) -> web::Response {
    std::string owner_id, link;
    {
        auto h = resources::main_db<db::Write>();
        const auto who = durin::owner_session(h, req);
        if (!who) return web::Response{.body = "owners only", .content_type = "text/plain", .status = web::status::forbidden};
        owner_id = who->user_id;
        std::vector<std::string> apps;
        for (const auto& [k, v] : req.form.owned().data) {
            if (!k.starts_with("app_") || v != "1") continue;
            for (auto& key : durin::split_keys(std::string_view(k).substr(4))) apps.push_back(std::move(key));
        }
        link = durin::invite_url(durin::mint_invite(h, who->user_id, durin::settings(), durin::now(), apps));
        log::info("durin: {} made an invite", who->name);
    }
    return web::to_response(owner_panel(owner_id, link));
}
