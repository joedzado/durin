#include <revet/web.hpp>
#include "durin.hpp"

// GET /.durin/signin.js on an app host: the app's "Sign in" link (a[href^="/.durin/start"]) asks for the
// passkey right on the app's page, then reloads into the app at the link's rd. A browser that cannot
// (no passkeys, no related origins, or any other failure) follows the link to the auth host as before.
// A cancelled prompt leaves the page as it was. No libraries.
namespace {
constexpr std::string_view script = R"JS((function () {
  "use strict";
  var enc = function (buf) {
    return btoa(String.fromCharCode.apply(null, new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  };
  var dec = function (s) {
    var bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4));
    return Uint8Array.from(bin, function (c) { return c.charCodeAt(0); }).buffer;
  };
  var post = function (url, body) {
    return fetch(url, { method: "POST", credentials: "same-origin", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
  };
  var busy = false;
  async function signIn(link) {
    var start = await post("/.durin/passkey/options", {});
    if (!start.ok) throw new Error("options");
    var got = await start.json();
    var o = got.options;
    var cred = await navigator.credentials.get({ publicKey: Object.assign({}, o, { challenge: dec(o.challenge) }) });
    var r = cred.response;
    var done = await post("/.durin/passkey/finish", {
      challenge_id: got.challenge_id,
      credential_id: enc(cred.rawId),
      client_data_json: enc(r.clientDataJSON),
      authenticator_data: enc(r.authenticatorData),
      signature: enc(r.signature),
      user_handle: r.userHandle ? enc(r.userHandle) : "",
      remember: link.dataset.remember === "0" ? "0" : "1",
    });
    if (done.status === 403) {
      var note = document.getElementById("durin-note") || link.insertAdjacentElement("afterend", document.createElement("p"));
      note.id = "durin-note";
      note.setAttribute("role", "status");
      note.textContent = "Your account doesn't have access to this app. Ask the owner for an invite.";
      var err = new Error("no_access");
      err.name = "NoAccess";
      throw err;
    }
    if (!done.ok) throw new Error("finish");
    var rd = new URL(link.href, location.href).searchParams.get("rd") || "/";
    var to = new URL(rd, location.href);
    if (rd.charAt(0) !== "/" || to.origin !== location.origin) to = new URL("/", location.href); // never another site
    if (to.href.indexOf("#") >= 0 && to.pathname + to.search === location.pathname + location.search) {
      history.replaceState(null, "", to.href); // this page with another #...: going there would load nothing
      location.reload();
    } else {
      location.replace(to.href);
    }
  }
  document.addEventListener("click", function (ev) {
    var link = ev.target.closest && ev.target.closest('a[href^="/.durin/start"]');
    if (!link || ev.defaultPrevented || ev.button !== 0 || ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.altKey) return;
    if (!window.PublicKeyCredential || !navigator.credentials || !window.fetch) return;
    ev.preventDefault();
    ev.stopImmediatePropagation();
    if (busy) return;
    busy = true;
    signIn(link).catch(function (e) {
      busy = false;
      if (e && (e.name === "NotAllowedError" || e.name === "AbortError" || e.name === "NoAccess")) return;
      location.href = link.href;
    });
  }, true);
})();
)JS";
const std::string etag = "\"" + durin::hash(script).substr(0, 16) + "\"";
} // namespace

static auto render_get(const web::Request& req) -> web::Response {
    if (req.headers.get_view("if-none-match") == etag) {
        web::Response same{.body = "", .content_type = "text/javascript", .status = web::status::not_modified};
        same.headers.data["ETag"] = etag;
        same.headers.data["Cache-Control"] = "public, max-age=3600";
        return same;
    }
    web::Response resp{.body = std::string(script), .content_type = "text/javascript"};
    resp.headers.data["ETag"] = etag;
    resp.headers.data["Cache-Control"] = "public, max-age=3600";
    return resp;
}
