#include <chrono>
#include <format>
#include <revet/auth/passkeys.hpp>
#include <revet/csrf.hpp>
#include <revet/htmx.hpp>
#include <revet/sanitize.hpp>
#include <revet/web.hpp>
#include "durin.hpp"
#include "resources.hpp"
#include "routes.hpp"
#include "scripts.hpp"
#include "styles.hpp"

static constexpr html::id PASSKEY_LIST{"passkey-list"};
static constexpr html::id OWNER_PANEL{"owner-panel"};

static auto date_text(long long unix_seconds) -> std::string {
    if (unix_seconds <= 0) return "never";
    return std::format("{:%Y-%m-%d}", std::chrono::sys_seconds{std::chrono::seconds{unix_seconds}});
}

static auto status_line() -> html::Node {
    return html::p{html::attr.id("durin-status"), styles::status, html::attr("aria-live", "polite")};
}

// The user's passkeys, each with a Remove button. Swapped by id after adding and removing.
[[revet::export]]
html::Node passkey_list(std::string_view user_id) {
    auto db = resources::main_db();
    const auto passkeys = web::auth::passkeys::list_passkeys(db, user_id);
    return html::div{PASSKEY_LIST, styles::rows,
        html::list(passkeys, [](const auto& p) -> html::Node {
            return html::div{styles::row,
                html::div{styles::grow,
                    html::div{styles::row_name, p.label.empty() ? std::string("Passkey") : p.label},
                    html::div{styles::meta, "Added " + date_text(p.created_at) + " · last used " + date_text(p.last_used_at) +
                                                (p.backup_state ? " · synced" : "")}},
                html::button{styles::btn, styles::btn_quiet, html::attr.type("button"), htmx::attr::post(urls::passkeys_remove),
                             htmx::attr::vals(R"({"credential_id":")" + p.credential_id + R"("})"), htmx::attr::target(PASSKEY_LIST),
                             htmx::attr::swap_outer_html(), "Remove"}};
        })};
}

static auto join_form(std::string_view invite, bool live, bool owner) -> html::Node {
    if (!invite.empty() && !live) return html::p{styles::meta, "This link was used, cancelled or has expired. Ask for a new one."};
    // Hidden until a fragment invite arrives. A ?invite= link from an older Durin opens it here.
    const bool open = !invite.empty() && live;
    return html::div{html::attr.id("join-block"), styles::setup, open ? html::Node{} : html::attr.hidden(),
        html::h2{styles::subheading, owner ? "Make the owner account" : "You're invited: make an account"},
        html::label{styles::field, "Name", html::input{html::attr.type("text"), html::attr.id("join-name"), html::attr.autocomplete("username")}},
        html::input{html::attr.type("hidden"), html::attr.id("invite-code"), html::attr.value(std::string(invite))},
        html::button{styles::btn, html::attr.type("button"), html::attr("data-durin", "join"), "Create a passkey"}};
}

// Signed out. `for_app` names the app that sent the visitor here, if any: they pressed its Sign in
// already, so the passkey prompt opens at once (data-durin-auto) and the button is only for a retry.
// `invite`: a ?invite= code, `live` or not, and whether it makes an `owner`.
[[revet::export]]
html::Node sign_in_page(const web::Request& req, std::string_view for_app, std::string_view invite, bool live, bool owner) {
    const bool auto_start = !for_app.empty() && invite.empty();
    return html::div{styles::card, html::attr("data-csrf", web::csrf::token_from(req)),
        auto_start ? html::attr("data-durin-auto", "signin") : html::Node{},
        html::h1{styles::heading, "Speak, friend, and enter"},
        for_app.empty() ? html::Node{} : html::Node(html::p{styles::meta, "Sign in to continue to ", html::strong{std::string(for_app)}, "."}),
        html::button{styles::btn, styles::btn_main, html::attr.type("button"), html::attr("data-durin", "signin"), "Sign in with a passkey"},
        html::label{styles::check, html::input{html::attr.type("checkbox"), html::attr.id("remember")}, " Remember me for a month"},
        status_line(),
        join_form(invite, live, owner),
        scripts::durin_tag()};
}

// "Use another account": sign out here, then the sign-in page for the same app and browser. /logout
// checks `rd` and `nonce_hash` again and drops them if they are not valid.
static auto switch_account(const web::Request& req, std::string_view rd, std::string_view nonce_hash) -> html::Node {
    return html::form{styles::inline_form, html::attr.method("post"), html::attr.action(std::string(urls::logout)), web::csrf::field(req),
                      html::input{html::attr.type("hidden"), html::attr.name("rd"), html::attr.value(std::string(rd))},
                      html::input{html::attr.type("hidden"), html::attr.name("n"), html::attr.value(std::string(nonce_hash))},
                      html::submit{styles::btn, styles::btn_quiet, "Use another account"}};
}

// Signed in at the auth host, and an app asks for a sign-in: go on as this account, or sign out here and
// pick another. `rd` and `nonce_hash` are the app's, already checked. Continue is a link, not a form:
// form-action 'self' would stop a form's redirect to the app.
[[revet::export]]
html::Node confirm_page(const web::Request& req, std::string_view app, std::string_view name, std::string_view rd,
                        std::string_view nonce_hash) {
    const auto query = "/?rd=" + sanitize::url_encode(rd) + "&n=" + std::string(nonce_hash);
    return html::div{
        styles::card,
        html::h1{styles::heading, "Sign in to " + std::string(app) + " as " + std::string(name) + "?"},
        html::a{styles::btn, styles::btn_main, styles::btn_link, html::attr.href(query + "&go=1"), "Continue"},
        switch_account(req, rd, nonce_hash)};
}

// Signed in at the auth host as an account that may not use the app asking.
[[revet::export]]
html::Node no_access_page(const web::Request& req, std::string_view app, std::string_view name, std::string_view rd,
                          std::string_view nonce_hash) {
    return html::div{styles::card,
        html::h1{styles::heading, std::string(app)},
        html::p{styles::meta, std::string(name) + " doesn't have access to " + std::string(app) + ". Ask the owner for an invite."},
        switch_account(req, rd, nonce_hash)};
}

// Owners only: who has an account, open invite links, and a button for a new one. `new_link` is shown
// once, right after it is made.
[[revet::export]]
html::Node owner_panel(std::string_view owner_id, std::string_view new_link) {
    auto db = resources::main_db();
    const auto everyone = durin::people(db);
    const auto invites = durin::open_invites(db);
    const auto apps = durin::apps_on_offer(db);
    const std::string me(owner_id);
    auto app_button = [&](const durin::Person& p, const durin::App& app, bool has) -> html::Node {
        return html::button{styles::btn, has ? styles::btn_main : styles::btn_quiet, html::attr.type("button"),
            htmx::attr::post(has ? urls::people_ungrant : urls::people_grant),
            htmx::attr::vals(R"({"user_id":")" + p.user_id + R"(","app":")" + app.joined() + R"("})"), htmx::attr::target(OWNER_PANEL),
            htmx::attr::swap_outer_html(), html::attr("aria-pressed", has ? "true" : "false"), app.name};
    };
    return html::div{OWNER_PANEL, styles::rows,
        html::h2{styles::subheading, "People"},
        html::list(everyone, [&](const durin::Person& p) -> html::Node {
            return html::div{styles::row,
                html::div{styles::grow,
                    html::div{styles::row_name, p.name, p.owner ? " · owner" : ""},
                    html::div{styles::meta, std::format("{} passkey{} · joined {}", p.passkeys, p.passkeys == 1 ? "" : "s", date_text(p.created_at))},
                    p.owner ? html::Node(html::div{styles::meta, "Every app"})
                            : html::Node([&] {
                                  const auto has = durin::apps_of(db, p.user_id);
                                  return html::div{styles::actions, html::attr("aria-label", "Apps " + p.name + " may use"),
                                      html::list(durin::with_granted(apps, has), [&](const durin::App& a) -> html::Node {
                                          return app_button(p, a, std::ranges::any_of(a.keys, [&](const std::string& k) {
                                              return std::ranges::find(has, k) != has.end();
                                          }));
                                      })};
                              }())},
                p.owner || p.user_id == me ? html::Node{}
                    : html::Node(html::button{styles::btn, styles::btn_quiet, html::attr.type("button"), htmx::attr::post(urls::people_remove),
                          htmx::attr::vals(R"({"user_id":")" + p.user_id + R"("})"), htmx::attr::target(OWNER_PANEL), htmx::attr::swap_outer_html(),
                          htmx::attr::confirm("Remove " + p.name + "? Their passkeys and sign-ins end now."), "Remove"})};
        }),
        html::h2{styles::subheading, "Invite links"},
        new_link.empty() ? html::Node{}
            : html::Node(html::div{styles::setup,
                  html::p{styles::meta, "Send this link to one person. It makes one account and works for 7 days. It won't be shown again."},
                  html::input{styles::link_box, html::attr.type("text"), html::attr.id("invite-link"), html::attr("readonly", "readonly"),
                              html::attr.value(std::string(new_link))},
                  html::button{styles::btn, html::attr.type("button"), html::attr("data-durin", "copy"), "Copy link"}}),
        invites.empty() ? html::Node(html::p{styles::meta, "No unused links."})
            : html::Node(html::div{styles::rows, html::list(invites, [](const durin::Invite& i) -> html::Node {
                  return html::div{styles::row,
                      html::div{styles::grow, html::div{styles::meta, "Made " + date_text(i.created_at) + (i.by.empty() ? "" : " by " + i.by) +
                                                                          " · expires " + date_text(i.expires_at) +
                                                                          " · apps: " + (i.apps.empty() ? std::string("none") : i.apps)}},
                      html::button{styles::btn, styles::btn_quiet, html::attr.type("button"), htmx::attr::post(urls::people_revoke),
                                   htmx::attr::vals(R"({"id":")" + i.id + R"("})"), htmx::attr::target(OWNER_PANEL),
                                   htmx::attr::swap_outer_html(), "Cancel"}};
              })}),
        html::div{styles::actions,
            html::button{styles::btn, html::attr.type("button"), html::attr("data-durin", "invite"), "Invite someone"}},
        html::dialog{styles::invite_dialog, html::attr.id("invite-dialog"), html::attr("aria-labelledby", "invite-title"),
            html::form{styles::rows, htmx::attr::post(urls::people_invite), htmx::attr::target(OWNER_PANEL), htmx::attr::swap_outer_html(),
                html::h2{styles::subheading, html::attr.id("invite-title"), "Invite someone"},
                html::p{styles::meta, apps.empty() ? "No apps yet: open one yourself first, and it shows up here. The link works without; you can add apps later."
                                             : "Pick the apps they may use. You'll get a one-use link to send them."},
                html::div{styles::app_picks, html::list(apps, [](const durin::App& a) -> html::Node {
                    return html::label{styles::check, html::checkbox{html::attr.name("app_" + a.joined()), html::attr.value("1")}, " " + a.name};
                })},
                html::div{styles::actions,
                    html::button{styles::btn, styles::btn_quiet, html::attr.type("button"), html::attr("data-durin", "close"), "Cancel"},
                    html::submit{styles::btn, styles::btn_main, "Make invite link"}}}}};
}

// Signed in at the auth host.
[[revet::export]]
html::Node account_page(const web::Request& req, std::string_view user_id, std::string_view name, std::string_view parent_id) {
    auto db = resources::main_db();
    const auto hosts = durin::hosts_of(db, parent_id);
    return html::div{styles::card, html::attr("data-csrf", web::csrf::token_from(req)),
        html::h1{styles::heading, "Signed in as ", std::string(name)},
        html::h2{styles::subheading, "Apps opened with this sign-in"},
        hosts.empty() ? html::Node(html::p{styles::meta, "None yet."})
                      : html::Node(html::div{styles::rows, html::list(hosts, [](const durin::HostSession& s) -> html::Node {
                            return html::a{styles::row, styles::row_link, html::attr.href("https://" + s.host + "/"),
                                           html::span{styles::row_name, s.host}, html::span{styles::meta, date_text(s.created_at)}};
                        })}),
        html::h2{styles::subheading, "Your passkeys"},
        passkey_list(user_id),
        html::div{styles::actions,
            html::button{styles::btn, html::attr.type("button"), html::attr("data-durin", "add"), "Add a passkey"},
            html::form{styles::inline_form, html::attr.method("post"), html::attr.action(std::string(urls::logout)), web::csrf::field(req),
                       html::submit{styles::btn, "Sign out"}},
            html::form{styles::inline_form, html::attr.method("post"), html::attr.action(std::string(urls::logout)), web::csrf::field(req),
                       html::input{html::attr.type("hidden"), html::attr.name("everywhere"), html::attr.value("1")},
                       html::submit{styles::btn, styles::btn_quiet, "Sign out everywhere"}}},
        durin::is_owner(db, user_id) ? owner_panel(user_id, "") : html::Node{},
        status_line(),
        scripts::durin_tag()};
}
