# Durin

One passkey sign-in for all your self-hosted apps.

Durin sits behind your reverse proxy. Sign in once at `auth.example.com`; after that every app on `*.example.com` signs you in with one click, like "Sign in with …". No passwords, no email, no outside service.

- **Passkeys only** — Face ID, Touch ID, a phone or a security key. No password to type, reuse or leak.
- **Private TLDs** — use names you make up, like `photos.home`, with no domain to buy and nothing public. Single sign-on usually shares one cookie across a domain, which browsers refuse on a bare TLD; Durin gives each app its own.
- **Several domains, one sign-in** — `notes.example.com` and `photos.home` open together.
- **Your proxy** — Caddy, nginx, Traefik, Envoy or HAProxy.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/dark.png">
  <img src="docs/img/light.png" alt="Durin's sign-in page and account page">
</picture>

## Install

```sh
git clone https://github.com/joedzado/durin && cd durin
./install.sh auth.example.com caddy
```

<img src="docs/img/install.svg" alt="1. Run install.sh with your sign-in address and your proxy. 2. Paste what it prints into the proxy. 3. Open the link to make your account.">

The first run also installs [Revet](https://github.com/joedzado/revet), the C++ framework Durin is written in, at one fixed commit, unless you already have it.

### On a private TLD

1. **Install** with any name you like:

   ```sh
   ./install.sh auth.home caddy
   ```

2. **Point the name at your server.** In your DNS server (Pi-hole, AdGuard Home, your router), send `*.home` to the machine running the proxy.

3. **Trust the certificate** on each device, once. Caddy makes its own, since nobody sells one for `home`. On macOS or Linux:

   ```sh
   sudo sh scripts/trust.sh root.crt home
   ```

Where to find `root.crt`, what to do on an iPhone, and choosing a name: [Private TLDs](docs/private-names.md).

**Already have Durin on a real domain?** Add `DURIN_DOMAINS=home` to `.env.local` and run `./install.sh`. The same sign-in opens both.

## Use

- **Protect an app:** add the app rule that `install.sh` printed. With Caddy that is one line, `import durin`.
- **Invite someone:** sign in at `auth.example.com` and press *Invite someone*, then pick the apps they may use. There is no other way to get an account, and owners can change the apps later.
- **Know who it is:** your app gets the account name in the `Remote-User` header.
- **Sign out of Durin:** on `auth.example.com`, once or everywhere; that ends every app session from that sign-in.
- **Sign in and out from inside an app:** Durin works like "Sign in with …": an app's Sign in button goes to `/.durin/start?rd=/`, and its Sign out button ends that app's session only:

  ```html
  <a href="/.durin/start?rd=/">Sign in</a>
  <script src="/.durin/signin.js" defer></script>
  <form method="post" action="/.durin/logout"><button>Sign out</button></form>
  ```

  With the script, Sign in asks for the passkey right on the app's page and reloads into the app; no trip to `auth.example.com`. It needs a browser with WebAuthn related origins (Safari 18, Chrome 128 and later); any other browser follows the link as before.

  To show signed-out visitors the app's own landing page instead of the sign-in page, see [Landing pages with Caddy](docs/caddy-snippet.md).
- **Update:** `git pull && ./install.sh`
- **Lost your passkey, or want a second owner:** run `./durin owner` on the server for a new owner link.

Owners can open every app; everyone else only the apps they were given. Durin is not an OIDC provider. Pick the sign-in name carefully: passkeys belong to it and do not survive a rename.

## Small

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/compare-dark.svg">
  <img src="docs/img/compare-light.svg" alt="Memory, idle: Durin 7 MB, Authelia 72 MB. Size: Durin 5 MB, Authelia 26 MB, Authentik 473 MB.">
</picture>

<sub>Measured November 2026 on Apple silicon. Memory: the running process, on the same machine (Authelia 4.39 in a container, without its Redis; Authentik not measured). Size: Durin's program; the others' compressed container images, with Postgres for Authentik 2026.8.</sub>

## Settings

None are needed. To change one, add it to `.env.local` and run `./install.sh`.

| Setting | Default | |
|---|---|---|
| `DURIN_DOMAINS` | | More domains you control for apps, such as `home,example.org` |
| `DURIN_CERT_HOSTS` | | If set, the only app hosts allowed an on-demand certificate, such as `photos.example.com`. The auth host is always allowed |
| `DURIN_IDLE_SECONDS` | `300` | Sign out after this long without activity |
| `DURIN_MAX_SECONDS` | `43200` | Sign out after this long regardless |
| `DURIN_REMEMBER_SECONDS` | `2592000` | How long "Remember me" lasts |
| `DURIN_USER_HEADER` | `Remote-User` | Header with the account name |
| `DURIN_APP_NAMES` | | How sign-in pages name apps, such as `photos=Photos,money.example.com=Budget` (a first label or a whole host). Otherwise the host's first label. When set, these are also the apps an owner can hand out; when not, every app someone has opened |
| `DURIN_PORT` | `3130` | Local port |

## More

- [Proxy recipes](docs/proxies.md)
- [Security](SECURITY.md): how it works, what it protects against, what it does not. Not independently audited.

MIT license.
