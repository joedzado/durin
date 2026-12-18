// Durin's entry point: serve, `owner` to print an owner link, or `remove <name>` to delete an account.
#include <print>
#include <string_view>
#include <vector>

#include <revet/log.hpp>
#include <revet/web.hpp>
#include "durin.hpp"
#include "resources.hpp"

namespace routes {
void setup(std::vector<web::Route>& out);
}
void site_init();

auto main(int argc, char** argv) -> int {
    const bool owner = argc > 1 && std::string_view(argv[1]) == "owner";
    const bool remove = argc > 1 && std::string_view(argv[1]) == "remove";
    const bool cli = owner || remove;
    if (remove && (argc < 3 || std::string_view(argv[2]).starts_with('-'))) {
        std::println(stderr, "usage: durin remove <name>");
        return 2;
    }
    try {
        web::init(argc, argv);
        web::log::set_level(cli ? web::log::Level::WARN : web::log::Level::INFO);
        if (!cli) web::log::init_from_env();
        site_init();
        if (owner) {
            auto h = resources::main_db<db::Write>();
            std::println("{}", durin::invite_url(durin::mint_owner_link(h)));
            return 0;
        }
        if (remove) {
            auto h = resources::main_db<db::Write>();
            const auto name = durin::lower(argv[2]);
            const auto uid = durin::id_of(h, name);
            if (!uid) {
                std::println(stderr, "durin: no such account: {}", name);
                return 1;
            }
            if (!durin::remove_person(h, *uid, true)) {
                std::println(stderr, "durin: cannot remove {} (last owner)", name);
                return 1;
            }
            std::println("removed {}", name);
            return 0;
        }
        std::vector<web::Route> all_routes;
        routes::setup(all_routes);
        web::listen(all_routes);
    } catch (const web::StartupError& e) {
        std::println(stderr, "{}", e.what());
        return e.exit_code;
    } catch (const std::exception& e) {
        std::println(stderr, "durin: {}", e.what());
        return 1;
    }
    return 0;
}
