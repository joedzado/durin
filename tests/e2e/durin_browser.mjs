// End-to-end test of Durin through a real proxy, in a headless Chromium with a virtual authenticator.
// No dependencies (Node 22+). Chromium sends these hosts to the proxy's address and trusts
// the proxy's certificate by its public key (pass the intermediate, or a self-signed leaf; Chromium
// ignores the flag for a root), so this needs no DNS or keychain changes.
//
//   OWNER_LINK=$(./durin owner) DURIN_AUTH_HOST=auth.example.com E2E_APPS=a.example.com,b.example.com,c.example.com \
//     node tests/e2e/durin_browser.mjs <chromium> <cert.pem> [proxy address[:port], default 127.0.0.1]
//
// E2E_APPS: three gated app hosts behind the proxy (the third only gets a forged code, from a stranger).
// E2E_LANDING (optional): a fourth app host behind the landing recipe (docs/caddy-snippet.md) whose /_landing
// has <a href="/.durin/start?rd=/inside">Sign in</a> and <script src="/.durin/signin.js" defer></script>, and
// whose other pages show "App <Remote-User>" in an h1 and a Sign out form: the passkey prompt on the app's page.
// E2E_OTHER (optional, with E2E_LANDING): a host behind the proxy that is no app host (any page), never listed.
// Run against an empty Durin database: it creates the first account (owner) and an invited one.
import { spawn, execFileSync } from "node:child_process";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const [, , CHROME, CA_CRT, ADDR = "127.0.0.1"] = process.argv;
const OWNER_LINK = process.env.OWNER_LINK || "";
const OWNER_CMD = process.env.OWNER_CMD || "";
const AUTH = process.env.DURIN_AUTH_HOST || "";
const [APP1, APP2, APP3] = (process.env.E2E_APPS || "").split(",");
const LANDING = process.env.E2E_LANDING || "";
const OTHER = process.env.E2E_OTHER || "";
if (!AUTH || !APP3) { console.log("set DURIN_AUTH_HOST and E2E_APPS (three hosts)"); process.exit(2); }
const DEBUG_PORT = 9334;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let failures = 0;
const check = (ok, what, extra = "") => { console.log(`${ok ? "PASS" : "FAIL"}  ${what}${extra ? "  " + extra : ""}`); if (!ok) failures++; };

const spki = execFileSync("sh", ["-c",
  `openssl x509 -in "${CA_CRT}" -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64`]).toString().trim();
const profile = mkdtempSync(join(tmpdir(), "durin-e2e-"));
const chrome = spawn(CHROME, ["--headless=new", `--remote-debugging-port=${DEBUG_PORT}`, `--user-data-dir=${profile}`,
  "--no-first-run", "--no-default-browser-check", "--disable-gpu",
  `--host-resolver-rules=${[AUTH, APP1, APP2, APP3, LANDING, OTHER].filter(Boolean).map((h) => `MAP ${h} ${ADDR}`).join(", ")}`, `--ignore-certificate-errors-spki-list=${spki}`, "about:blank"], { stdio: "ignore" });

async function connect() {
  for (let i = 0; i < 50; i++) {
    try { return (await (await fetch(`http://127.0.0.1:${DEBUG_PORT}/json/version`)).json()).webSocketDebuggerUrl; } catch { await sleep(200); }
  }
  throw new Error("Chrome did not start");
}
const ws = new WebSocket(await connect());
await new Promise((r) => (ws.onopen = r));
let nextId = 1; const pending = new Map();
let onPaused = null;
const pagesOpened = []; // every page the browser loads (document requests), to tell an in-page sign-in from a trip
ws.onmessage = (m) => {
  const msg = JSON.parse(m.data);
  if (msg.method === "Network.requestWillBeSent" && msg.params.type === "Document") pagesOpened.push(msg.params.request.url);
  if (msg.method === "Fetch.requestPaused" && onPaused) onPaused(msg.params);
  if (msg.id && pending.has(msg.id)) { const { res, rej } = pending.get(msg.id); pending.delete(msg.id); msg.error ? rej(new Error(JSON.stringify(msg.error))) : res(msg.result); }
};
const send = (method, params = {}, sessionId) => new Promise((res, rej) => {
  const id = nextId++; pending.set(id, { res, rej });
  ws.send(JSON.stringify({ id, method, params, ...(sessionId ? { sessionId } : {}) }));
});
const { targetId } = await send("Target.createTarget", { url: "about:blank" });
const { sessionId } = await send("Target.attachToTarget", { targetId, flatten: true });
const cdp = (m, p) => send(m, p, sessionId);
await cdp("Page.enable"); await cdp("Runtime.enable"); await cdp("Network.enable"); await cdp("WebAuthn.enable");
const { authenticatorId } = await cdp("WebAuthn.addVirtualAuthenticator", { options: { protocol: "ctap2", transport: "internal",
  hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true } });

const ev = async (expr) => {
  const r = await cdp("Runtime.evaluate", { expression: expr, awaitPromise: true, returnByValue: true });
  if (r.exceptionDetails) throw new Error(r.exceptionDetails.text + " " + JSON.stringify(r.exceptionDetails.exception?.description));
  return r.result.value;
};
const here = async () => { try { return await ev("location.host + location.pathname"); } catch { return ""; } };
const until = async (expr, what, ms = 10000) => {
  const t = Date.now();
  while (Date.now() - t < ms) { try { if (await ev(expr)) return true; } catch {} await sleep(150); }
  console.log("  timed out waiting for:", what, "at", await here()); return false;
};
const goto = async (url) => { await cdp("Page.navigate", { url }); await sleep(300); await until(`document.readyState === "complete"`, "load"); };
const cookies = async (url) => (await cdp("Network.getCookies", { urls: [url] })).cookies;
const status = () => ev(`document.getElementById("durin-status")?.textContent ?? ""`);

// Signed in at the auth host, an app's sign-in asks "Sign in to <App> as <name>?": press Continue.
const proceed = async () => {
  check(await until(`document.querySelector("h1") && document.querySelector("h1").textContent.startsWith("Sign in to ")`, "asked to continue"),
    "a signed-in visitor is asked which account to use", await here());
  await ev(`[...document.querySelectorAll("a")].find((a) => a.textContent === "Continue").click()`);
};

try {
  // 1. An app host sends a stranger to the auth host, carrying the address
  await goto(`https://${APP1}/review?x=1`);
  check(await ev("location.host") === `${AUTH}`, `${APP1} without a session lands on ${AUTH}`, await here());
  check((await ev("location.search")).includes(encodeURIComponent(`https://${APP1}/review?x=1`)), "with the original address in rd");
  check(await ev(`typeof PublicKeyCredential === "function"`), `${AUTH} is a secure context with WebAuthn (cert trusted)`);

  // 2. Sign-up needs a link
  check(!(await ev(`document.getElementById("join-block") && !document.getElementById("join-block").hidden`)), "no sign-up without a link");

  // 3. The owner link makes the first account; then straight on to the app
  await goto(OWNER_LINK);
  check(await ev(`document.getElementById("join-block") && !document.getElementById("join-block").hidden && document.getElementById("join-name").value === ""`), "the owner link shows an empty new-account form");
  await ev(`document.getElementById("join-name").value = "owner"`);
  await ev(`document.querySelector("[data-durin=join]").click()`);
  check(await until(`document.body.innerText.includes("Signed in as owner")`, "owner signed in"), "the owner link makes an account and signs it in", await status());
  await goto(`https://${APP1}/review?x=1`);
  await proceed();
  check(await until(`location.host === "${APP1}"`, `back on ${APP1}`), `one sign-in opens ${APP1}`, await here());
  check(await ev("location.pathname + location.search") === "/review?x=1", "at the original path", await ev("location.pathname + location.search"));
  const fc = (await cookies(`https://${APP1}/`)).find((c) => c.name === "__Host-durin");
  check(!!fc && fc.secure && fc.httpOnly && fc.domain === `${APP1}` && fc.session, `${APP1} has a host-only Secure HttpOnly session cookie`, JSON.stringify(fc && { d: fc.domain, s: fc.secure, h: fc.httpOnly, session: fc.session }));
  check(!(await cookies(`https://${APP1}/`)).some((c) => c.name === "_csrf"), "no Durin CSRF cookie planted on the app host");

  // 4. One sign-in covers a second app, with no passkey prompt
  await goto(`https://${APP2}/`);
  await proceed();
  check(await until(`location.host === "${APP2}"`, `on ${APP2}`), `${APP2} opens without signing in again`, await here());
  check(await ev(`document.title`) !== "Sign in", "and shows the app", await ev("document.title"));

  // 5. The account page lists both, and refuses an open redirect
  await goto(`https://${AUTH}/`);
  check(await ev(`document.body.innerText.includes("Signed in as owner")`), `${AUTH} shows the signed-in user`);
  check(await ev(`document.body.innerText.includes("${APP1}") && document.body.innerText.includes("${APP2}")`), "lists the apps opened");
  const hdrs = await ev(`fetch(location.href).then((r) => [r.headers.get("cache-control"), r.headers.get("referrer-policy"), r.headers.get("x-frame-options"), (r.headers.get("content-security-policy") || "").includes("frame-ancestors 'none'")].join("|"))`);
  check(hdrs === "no-store|no-referrer|DENY|true", "pages are not cached, framed or sent as a referrer", hdrs);
  await goto(`https://${AUTH}/?rd=` + encodeURIComponent("https://evil.example/"));
  check(await ev("location.host") === `${AUTH}`, "rd to another domain is ignored", await here());
  await goto(`https://${AUTH}/?rd=` + encodeURIComponent(`https://${APP1}@evil.example/`));
  check(await ev("location.host") === `${AUTH}`, "rd with userinfo is ignored", await here());

  // 7. Sign out ends every app session. 8. Then an app's sign-in opens the passkey prompt by itself (the app's
  //    Sign in was the click), with "remember me" as last chosen on this device, and lands in the app.
  const oldApp = (await cookies(`https://${APP1}/`)).find((c) => c.name === "__Host-durin")?.value;
  await goto(`https://${AUTH}/`);
  await ev(`[...document.querySelectorAll("form button, form input[type=submit]")].find((b) => (b.textContent || b.value) === "Sign out").click()`);
  await until(`document.querySelector("[data-durin=signin]")`, "sign-in page");
  check(!(await ev(`document.getElementById("join-block") && !document.getElementById("join-block").hidden`)), "still no sign-up without a link");
  await ev(`document.getElementById("remember").checked = true; document.getElementById("remember").dispatchEvent(new Event("change"))`);
  const before = (await cdp("WebAuthn.getCredentials", { authenticatorId })).credentials[0]?.signCount ?? -1;
  await goto(`https://${APP1}/`);
  check(await until(`location.host === "${APP1}"`, `back on ${APP1}`), `after sign-out, ${APP1} takes a passkey sign-in, started without a click`, `${await here()} status="${await status().catch(() => "")}"`);
  const fc2 = (await cookies(`https://${APP1}/`)).find((c) => c.name === "__Host-durin");
  check(!!fc2 && fc2.value !== oldApp, `${APP1}'s old cookie was replaced by a new session`);
  check(!!fc2 && !fc2.session && fc2.expires - Date.now() / 1000 > 20 * 86400, "remember me: the app cookie lasts weeks", fc2 && String(Math.round((fc2.expires - Date.now() / 1000) / 86400)) + " days");
  const after = (await cdp("WebAuthn.getCredentials", { authenticatorId })).credentials[0]?.signCount ?? -1;
  check(after > before, "authenticator counter advanced", `${before} -> ${after}`);

  // 9. Owner controls: the first account is the owner, invites make one account each, owners remove people
  await goto(`https://${AUTH}/`);
  check(await ev(`!!document.getElementById("owner-panel")`), "the first account is the owner (owner panel shown)");
  await ev(`[...document.querySelectorAll("#owner-panel button")].find((b) => b.textContent === "Invite someone").click()`);
  check(await until(`document.getElementById("invite-dialog").open`, "invite dialog"), "Invite someone opens the dialog");
  const box = (host) => `document.querySelector('#invite-dialog input[type=checkbox][name*="${host.split(".")[0]}"]')`;
  check(await ev(`!!${box(APP1)} && !!${box(APP2)}`), "which offers the apps opened so far");
  await ev(`${box(APP1)}.click()`);
  await ev(`[...document.querySelectorAll("#invite-dialog button")].find((b) => b.textContent === "Make invite link").click()`);
  await until(`document.getElementById("invite-link")`, "invite link");
  const link = await ev(`document.getElementById("invite-link").value`);
  check(link.startsWith(`https://${AUTH}/#invite=`), "owner gets an invite link", link.slice(0, 40) + "…");

  // A second, separate browser (its own cookies and authenticator) for the invited person
  const { browserContextId } = await send("Target.createBrowserContext");
  const g = await send("Target.createTarget", { url: "about:blank", browserContextId });
  const gsid = (await send("Target.attachToTarget", { targetId: g.targetId, flatten: true })).sessionId;
  const gcdp = (m, p) => send(m, p, gsid);
  await gcdp("Page.enable"); await gcdp("Runtime.enable"); await gcdp("WebAuthn.enable");
  const gAuth = (await gcdp("WebAuthn.addVirtualAuthenticator", { options: { protocol: "ctap2", transport: "internal",
    hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true } })).authenticatorId;
  const gev = async (expr) => {
    const r = await gcdp("Runtime.evaluate", { expression: expr, awaitPromise: true, returnByValue: true });
    if (r.exceptionDetails) throw new Error(r.exceptionDetails.text + " " + JSON.stringify(r.exceptionDetails.exception?.description));
    return r.result.value;
  };
  const guntil = async (expr, what, ms = 10000) => {
    const t = Date.now();
    while (Date.now() - t < ms) { try { if (await gev(expr)) return true; } catch {} await sleep(150); }
    console.log("  timed out waiting for:", what); return false;
  };
  const ggoto = async (url) => { await gcdp("Page.navigate", { url }); await sleep(300); await guntil(`document.readyState === "complete"`, "load"); };
  const gpost = (url, body) => gev(`fetch(${JSON.stringify(url)}, { method: "POST", headers: { "content-type": "application/json",
    "x-csrf-token": document.querySelector("[data-csrf]").dataset.csrf }, body: ${JSON.stringify(JSON.stringify(body))} }).then((r) => r.status)`);

  await gcdp("Network.enable");
  await ggoto(`https://${APP3}/.durin/callback?code=madeup&rd=/`);
  check(await gev("location.host") === AUTH, "a forged code sends a stranger to sign in", await gev("location.host"));
  check((await gcdp("Network.getCookies", { urls: [`https://${APP3}/`] })).cookies.every((c) => c.name !== "__Host-durin"), "and sets no cookie");
  await ggoto(`https://${AUTH}/`);
  check(!(await gev(`document.getElementById("join-block") && !document.getElementById("join-block").hidden`)), "no sign-up form without an invite");
  check(await gpost("/passkey/register/options", { name: "late" }) === 403, "no account without a link");
  await ggoto(OWNER_LINK);
  const usedOwner = await gev(`document.getElementById("invite-code")?.value ?? ""`);
  check(usedOwner.length > 10 && await gpost("/passkey/register/options", { name: "late", invite: usedOwner }) === 403, "the owner link works only once");
  check(await gpost("/passkey/register/options", { name: "late", invite: "forged" }) === 403, "a forged invite is refused");
  await ggoto(link);
  check(await gev(`document.getElementById("join-block") && !document.getElementById("join-block").hidden`), "the invite link shows the new-account form");
  await gev(`document.getElementById("join-name").value = "guest"`);
  await gev(`document.querySelector("[data-durin=join]").click()`);
  check(await guntil(`document.querySelector("h1")?.textContent === "Signed in as guest"`, "guest signed in"), "the invite makes an account and signs it in");
  check(!(await gev(`!!document.getElementById("owner-panel")`)), "an invited account is not an owner");
  check(await gpost("/people/invite", {}) === 403, "a non-owner cannot make invites");
  await ggoto(`https://${APP2}/`);
  check(await gev(`location.host === "${AUTH}" && document.body.innerText.includes("doesn't have access")`), `the guest may not open ${APP2}`, await gev("location.host"));
  check(await gev(`document.querySelector("form input[name=rd]")?.value === "https://${APP2}/"`), "and Use another account goes on to the same app");
  await ggoto(`https://${APP1}/`);
  await gev(`[...document.querySelectorAll("a")].find((a) => a.textContent === "Continue").click()`);
  check(await guntil(`location.host === "${APP1}"`, `guest on ${APP1}`), `but opens ${APP1}, the app on the invite`);

  await gcdp("Network.clearBrowserCookies");
  await ggoto("about:blank");
  await ggoto(link);
  const usedInvite = await gev(`document.getElementById("invite-code")?.value ?? ""`);
  check(usedInvite.length > 10 && await gpost("/passkey/register/options", { name: "other", invite: usedInvite }) === 403, "an invite works only once");

  // A code made for one browser's nonce does not sign another browser in (login CSRF): hold back the
  // hand-off the signed-in owner's browser is sent on, and open it in the signed-out guest's browser.
  const caught = [];
  onPaused = (p) => { caught.push(p.request.url); send("Fetch.failRequest", { requestId: p.requestId, errorReason: "Aborted" }, sessionId); };
  await cdp("Fetch.enable", { patterns: [{ urlPattern: "*/.durin/callback*", requestStage: "Request" }] });
  await cdp("Page.navigate", { url: `https://${AUTH}/?rd=${encodeURIComponent(`https://${APP3}/x`)}&n=${"a".repeat(64)}&go=1` });
  for (let i = 0; i < 40 && caught.length === 0; i++) await sleep(150);
  await cdp("Fetch.disable"); onPaused = null;
  check(caught.length === 1 && caught[0].startsWith(`https://${APP3}/.durin/callback?code=`), "a signed-in browser is handed a code for the nonce hash it was given", caught[0]);
  await gcdp("WebAuthn.clearCredentials", { authenticatorId: gAuth }); // or the sign-in page's own passkey prompt signs the guest in
  await ggoto(caught[0]);
  check(await gev("location.host") === AUTH, "that code signs nobody in elsewhere: the other browser lands on sign-in", await gev("location.host"));
  check((await gcdp("Network.getCookies", { urls: [`https://${APP3}/`] })).cookies.every((c) => c.name !== "__Host-durin"), "and gets no session cookie");

  await goto(`https://${AUTH}/`);
  check(await ev(`document.getElementById("owner-panel").textContent.includes("guest")`), "the owner sees the new account");
  await ev(`window.confirm = () => true`);
  await ev(`[...document.querySelectorAll("#owner-panel .row")].find((r) => r.textContent.includes("guest")).querySelectorAll("button").forEach((b) => b.textContent === "Remove" && b.click())`);
  check(await until(`!document.getElementById("owner-panel").textContent.includes("guest")`, "guest gone"), "the owner removes the account");
  check(!(await ev(`[...document.querySelectorAll("#owner-panel .row")].some((r) => r.textContent.includes("owner") && r.querySelector("button"))`)),
    "the owner's own row has no Remove button");

  // 9b. A second owner cannot be removed from the web UI
  if (OWNER_CMD) {
    const owner2Link = execFileSync("sh", ["-c", OWNER_CMD], { encoding: "utf8" }).trim();
    await gcdp("Network.clearBrowserCookies");
    await ggoto("about:blank");
    await ggoto(owner2Link);
    await gev(`document.getElementById("join-name").value = "owner2"`);
    await gev(`document.querySelector("[data-durin=join]").click()`);
    check(await guntil(`document.querySelector("h1")?.textContent === "Signed in as owner2"`, "owner2 signed in"), "a second owner link makes a second owner");
    check(await gev(`!!document.getElementById("owner-panel")`), "second owner sees the owner panel");
    check(!(await gev(`[...document.querySelectorAll("#owner-panel .row")].some((r) => r.textContent.includes("owner") && r.querySelector("button"))`)),
      "no owner row has a Remove button for second owner");

    await goto(`https://${AUTH}/`);
    check(await ev(`document.getElementById("owner-panel").textContent.includes("owner2")`), "first owner sees second owner");
    check(!(await ev(`[...document.querySelectorAll("#owner-panel .row")].some((r) => r.textContent.includes("owner") && r.querySelector("button"))`)),
      "no owner row has a Remove button for first owner");
  }
  await send("Target.disposeBrowserContext", { browserContextId });
  // 10. A signed-in user adds a second passkey (a fresh authenticator: the first one already holds one)
  await goto(`https://${AUTH}/`);
  await cdp("WebAuthn.removeVirtualAuthenticator", { authenticatorId });
  await cdp("WebAuthn.addVirtualAuthenticator", { options: { protocol: "ctap2", transport: "internal",
    hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true } });
  await ev(`document.querySelector("[data-durin=add]").click()`);
  check(await until(`document.getElementById("durin-status").textContent === "Passkey added."`, "passkey added"), "a signed-in user adds a second passkey", await status());
  check(await until(`document.querySelectorAll("#passkey-list .row").length === 2`, "two passkeys listed"), "and the list shows both");

  // 11. The passkey prompt on an app's own page (E2E_LANDING): a signed-out visit lists the app host at
  //     /.well-known/webauthn, so its page can ask for the passkey with no trip to the auth host. A host not
  //     listed is refused by the browser, and the page then takes the trip as before.
  if (LANDING) {
    const h1 = () => ev(`document.querySelector("h1")?.textContent ?? ""`);
    // As the browser fetches it: from the auth host itself, with no cookies (a page on another origin could not read it).
    const relatedOrigins = () => execFileSync("curl", ["-sk", "--connect-to", `${AUTH}:443:${ADDR.includes(":") ? ADDR : ADDR + ":443"}`,
      "-w", "|%{http_code}|%{content_type}", `https://${AUTH}/.well-known/webauthn`], { encoding: "utf8" });
    const unlisted = relatedOrigins();
    check(!unlisted.includes(`"https://${LANDING}"`), `${LANDING} is not listed before its first visit`, unlisted);
    if (OTHER) {
      await goto(`https://${OTHER}/`);
      const refused = await ev(`navigator.credentials.get({ publicKey: { challenge: new Uint8Array(32), rpId: "${AUTH}", userVerification: "required" } }).then(() => "ok", (e) => e.name)`);
      check(refused === "SecurityError", "the browser refuses the auth host's passkeys on a page not listed", refused);
    }

    await goto(`https://${LANDING}/`);
    check(await h1() === "Landing", `signed out, ${LANDING} shows its own landing page`, await h1());
    const js = await ev(`fetch("/.durin/signin.js").then(async (r) => [r.status, r.headers.get("content-type"), r.headers.get("cache-control"), !!r.headers.get("etag"), (await r.text()).includes("/.durin/passkey/finish")].join("|"))`);
    check(js === "200|text/javascript|public, max-age=3600|true|true", "the app host serves the sign-in script, cached", js);
    const wk = relatedOrigins();
    check(wk.endsWith("|200|application/json") && wk.includes(`"https://${LANDING}"`) && wk.includes(`"https://${APP1}"`) && !wk.includes(`"https://${AUTH}"`),
      "that visit lists the app's origin as related", wk);

    pagesOpened.length = 0;
    await ev(`document.querySelector('a[href^="/.durin/start"]').click()`);
    check(await until(`location.pathname === "/inside" && document.querySelector("h1")?.textContent === "App owner"`, "signed in in place"),
      "Sign in on the app's page asks for the passkey there and opens the app at rd", `${await here()} pages: ${pagesOpened.join(" ")}`);
    check(pagesOpened.length === 1 && !pagesOpened.some((u) => new URL(u).host === AUTH || u.includes("/.durin/")),
      "with no page from the auth host, no start, no callback: one page load", pagesOpened.join(" "));
    const lc = (await cookies(`https://${LANDING}/`)).find((c) => c.name === "__Host-durin");
    check(!!lc && lc.secure && lc.httpOnly && lc.domain === LANDING && !lc.session && lc.expires - Date.now() / 1000 > 20 * 86400,
      "a host-only Secure HttpOnly cookie that stays", JSON.stringify(lc && { d: lc.domain, s: lc.secure, h: lc.httpOnly, session: lc.session }));

    await ev(`[...document.querySelectorAll("form button")].find((b) => b.textContent === "Sign out").click()`);
    check(await until(`document.querySelector("h1")?.textContent === "Landing"`, "landing again"), "the app's Sign out goes back to its landing page", await h1());
    check(!(await cookies(`https://${LANDING}/`)).some((c) => c.name === "__Host-durin" && c.value), "and drops the cookie");

    // A browser that refuses (as above): the link is followed to the auth host, then back signed in.
    await ev(`navigator.credentials.get = () => Promise.reject(new DOMException("not listed", "SecurityError"))`);
    await ev(`document.querySelector('a[href^="/.durin/start"]').click()`);
    await until(`location.host === "${AUTH}"`, "the auth host", 5000);
    if (await ev("location.host") === AUTH) await proceed();
    check(await until(`location.host === "${LANDING}" && location.pathname === "/inside" && document.querySelector("h1")?.textContent === "App owner"`, "signed in"),
      "otherwise Sign in falls back to the auth host's sign-in, and lands signed in", await here());

    // A cancelled prompt stays on the page.
    await ev(`[...document.querySelectorAll("form button")].find((b) => b.textContent === "Sign out").click()`);
    await until(`document.querySelector("h1")?.textContent === "Landing"`, "landing again");
    await ev(`navigator.credentials.get = () => Promise.reject(new DOMException("cancelled", "NotAllowedError"))`);
    await ev(`document.querySelector('a[href^="/.durin/start"]').click()`);
    await sleep(800);
    check((await ev("location.host")) === LANDING && await h1() === "Landing", "a cancelled prompt leaves the landing page as it was", await here());

    // A made-up answer opens nothing; a POST from another site is refused.
    const madeUp = await ev(`fetch("/.durin/passkey/finish", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ challenge_id: "0".repeat(32), credential_id: "x", client_data_json: "e30", authenticator_data: "AA", signature: "AA" }) }).then((r) => r.status)`);
    check(madeUp === 401, "a made-up answer is refused", String(madeUp));
    const cross = execFileSync("curl", ["-sk", "--connect-to", `${LANDING}:443:${ADDR.includes(":") ? ADDR : ADDR + ":443"}`, "-o", "/dev/null", "-w", "%{http_code}",
      "-H", "content-type: application/json", "-H", "sec-fetch-site: cross-site", "-X", "POST", "-d", "{}", `https://${LANDING}/.durin/passkey/options`], { encoding: "utf8" });
    check(cross === "403", "another site cannot ask for a challenge", cross);
  }
} catch (e) {
  console.log("ERROR", e.message); failures++;
} finally {
  ws.close(); chrome.kill();
}
console.log(failures === 0 ? "ALL DURIN CHECKS PASSED" : `${failures} FAILED`);
process.exit(failures === 0 ? 0 : 1);
