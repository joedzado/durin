// /.durin/signin.js in a small stand-in for the browser: after a good passkey, does the page load again,
// and where? Usage: node signin_script.mjs <script file> <page address> <Sign in link's rd>
// Prints "loaded <path>" or "stayed <path>". Navigation follows the HTML standard: going to an address
// that differs only in a "#..." it carries moves within the page and loads nothing.
import { readFileSync } from "node:fs";

const [, , file, page, rd] = process.argv;
let at = new URL(page);
let loaded = false;
const bare = (u) => u.href.split("#")[0];
const go = (to) => {
  const next = new URL(to, at);
  if (bare(next) !== bare(at) || !next.href.includes("#")) loaded = true;
  at = next;
};
const location = {
  get href() { return at.href; }, set href(v) { go(v); },
  get origin() { return at.origin; },
  get pathname() { return at.pathname; }, get search() { return at.search; }, get hash() { return at.hash; },
  replace: go, assign: go, reload() { loaded = true; },
};
const history = { replaceState(_s, _t, to) { at = new URL(to, at); } };
const link = { href: new URL("/.durin/start?rd=" + encodeURIComponent(rd), at).href, dataset: {}, closest: () => link };
let click;
const document = { addEventListener: (_type, f) => { click = f; }, getElementById: () => null };
const bytes = new Uint8Array([1, 2, 3]).buffer;
const navigator = { credentials: { get: async () => ({ rawId: bytes, response: { clientDataJSON: bytes, authenticatorData: bytes, signature: bytes } }) } };
const fetch = async () => ({ ok: true, status: 200, json: async () => ({ challenge_id: "c", options: { challenge: "AQID" } }) });
const window = { PublicKeyCredential: {}, fetch };

new Function("window", "document", "navigator", "location", "history", "fetch", readFileSync(file, "utf8"))(
  window, document, navigator, location, history, fetch);
click({ target: link, button: 0, preventDefault() {}, stopImmediatePropagation() {} });
await new Promise((r) => setTimeout(r, 20));
console.log(`${loaded ? "loaded" : "stayed"} ${at.origin === new URL(page).origin ? "" : at.origin}${at.pathname}${at.search}${at.hash}`);
