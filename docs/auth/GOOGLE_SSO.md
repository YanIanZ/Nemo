# Google OpenID Connect for Nemo

This optional sign-in establishes a verified Google identity in the **Nemo account portal**. The session page displays that identity. Kelp still controls player login, account restrictions and ticket issuance. No account merging, automatic linking by email, password forwarding or gameplay ticket issuance occurs through Google.

## Configuration

1. Register a Web application client in the operator's own Google project. Configure the consent screen and test users. Use a supported system browser. Do not bypass restrictions on embedded user agents.
2. Register the exact callback `https://<login_host>[:login_port]/player/sso/callback`. Port 443 is omitted. A loopback example is `https://localhost:8443/player/sso/callback`. Use a trusted certificate. Do not expose the origin to the public.
3. Add this fragment to a working HTTPS gateway configuration with a private Kelp control socket. Use a stable port matching the registered URI and replace the example client ID.

```json
{
  "login_host": "localhost",
  "login_port": 8443,
  "google_client_id": "123-example.apps.googleusercontent.com"
}
```

4. Inject `NEMO_GOOGLE_CLIENT_SECRET` from a secret manager into the service environment. Keep the value out of source, shell history and logs. Run `target/debug/nemo --check-config CONFIG.json` first. Apply changes on a controlled restart. Omit the client ID to disable all Google routes.
5. Open `/player/login/dashboard` and choose **Sign in with Google**. View the verified email through `/player/account` or `/player/sso`. Sign out of Nemo SSO independently from gameplay. This does not sign out of the Google account in the browser.

## Security and limits

Allow TLS egress to Google's token and JWKS hosts. Exclude all `/player/` traffic from caching. Omit callback queries and Location, Cookie and Set-Cookie headers in reverse proxy, tracing and edge logs. The authorization code, state and nonce are sensitive. Do not record raw ID tokens, browser identifiers or email addresses.

The start POST requires the dashboard CSRF token and matching origin. The browser binding uses a Secure HttpOnly SameSite=Lax host cookie for the top-level callback. Each flow expires after five minutes. The code exchange uses PKCE S256 and a fixed redirect URI. Nemo validates RS256 signatures, issuer, audience, authorized party when present, timestamps, nonce, subject and verified email. No offline access is requested. An opaque Secure HttpOnly SameSite=Strict portal cookie expires in at most 900 seconds or earlier upon token expiry. Restart clears all portal state. Each map is capped at 1,024 records. At most four provider exchanges run together. Signing keys are cached for five minutes. Unexpected keys fail closed until the next fetch.

[Google OpenID Connect reference](https://developers.google.com/identity/openid-connect/openid-connect)

## Kelp handoff

Kelp would need an authenticated, versioned operation for explicit account linking and subsequent sign-in using the issuer and stable subject. Require fresh proof of Kelp account ownership before linking, uniqueness enforcement, revocation, ban checks, one-time exchange identifiers and ordinary session generation rotation. Never interpret an email address or ID token as an op 6 remembered grant. No new control opcode is assigned here.

## Local verification

Run `cargo test --locked` and `python3 -B tests/google_sso.py target/debug/nemo` after building. Tests generate an ephemeral RSA key, exercise signed token claims and session isolation, and inspect HTTPS redirects without following them. Live provider consent, exchange and browser callback require a configured OAuth project.
