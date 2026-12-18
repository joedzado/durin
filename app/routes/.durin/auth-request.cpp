#include <revet/web.hpp>
#include "durin.hpp"

// GET /.durin/auth-request: forward auth for nginx auth_request, which takes only 2xx, 401 and 403.
// 200 + user header, or 401 with the sign-in address in Location for `error_page 401 =302`.
static auto render_get(const web::Request& req) -> web::Response {
    return durin::forward_auth(
        req, false, [] { return resources::main_db<db::Read>(); }, [] { return resources::main_db<db::Write>(); });
}
