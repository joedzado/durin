# Landing pages with Caddy

The recipe in [proxies.md](proxies.md) sends a signed-out visitor straight to the sign-in page. This one shows them the app's own landing page instead, like any app with a "Sign in with …" button.

```caddy
(durin) {
	route {
		# Only Durin sets Remote-User.
		request_header -Remote-User
		reverse_proxy /.durin/* 127.0.0.1:3130
		# Signed out, reading: the app's own landing page, with no Remote-User.
		@read method GET HEAD
		forward_auth @read 127.0.0.1:3130 {
			uri /.durin/verify
			copy_headers Remote-User
			@signed_out status 3xx
			handle_response @signed_out {
				rewrite * /_landing
			}
		}
		# Signed out, writing: to sign-in, as before.
		@write not method GET HEAD
		forward_auth @write 127.0.0.1:3130 {
			uri /.durin/verify
			copy_headers Remote-User
		}
	}
}

auth.example.com {
	reverse_proxy 127.0.0.1:3130
}

app.example.com {
	import durin
	reverse_proxy 127.0.0.1:8080
}
```

`/.durin/*` still goes to Durin first, so sign-in and sign-out work without a session.

## What the app does

- **`GET /_landing`**: its public page for signed-out visitors. Any signed-out GET arrives there (the query string is kept), always without `Remote-User`. Every other route can trust `Remote-User`.
- **Sign in**: a link to `/.durin/start?rd=/` (or another path on the app to come back to), and `<script src="/.durin/signin.js" defer></script>`. With the script the passkey prompt opens right on the landing page, and a success reloads into `rd` signed in. The landing page's first visit lists the app's origin at `https://auth.example.com/.well-known/webauthn`, which browsers with WebAuthn related origins need (at most five sites: hosts under the auth host's domain first). That sign-in is remembered for `DURIN_REMEMBER_SECONDS` (`data-remember="0"` on the link: it ends when idle instead). A cancelled prompt stays on the page; other browsers, or any other failure, follow the link as before: someone already signed in at `auth.example.com` is asked "Sign in to App as name?" and presses Continue once; anyone else gets the passkey prompt straight away. Either way they come back to `rd`, signed in. The app is named by `DURIN_APP_NAMES`, else by its host's first label.
- **Sign out**: a form on the app's own page. It ends this app's session only, then goes to `/`, which shows the landing page again.

```html
<a href="/.durin/start?rd=/">Sign in</a>
<script src="/.durin/signin.js" defer></script>
<form method="post" action="/.durin/logout"><button>Sign out</button></form>
```

The sign-out takes no token: Durin refuses it unless the browser says it came from a page on the same host (`Sec-Fetch-Site`, `Origin` or `Referer`), and a GET does nothing.

Signing out at `auth.example.com` ends the Durin sign-in and every app session that came from it.
