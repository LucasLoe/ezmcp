# Consumer App MCP — minimal Keycloak OAuth proxy

Exactly **one tool**, `whoami`, returning the authenticated user's subject and email.
Express + TypeScript, MCP Streamable HTTP, and the **original Keycloak access and refresh tokens**.
No locally issued JWTs, replacement refresh tokens, Portal integration, or Keycloak configuration changes.

All direct dependencies were checked against the npm registry's `latest` tag when this example was created.
Versions are pinned in `package.json`; `package-lock.json` locks the complete dependency tree.

## Run

Requires Node.js **22.13+**.

```sh
npm ci
cp .env.example .env
# Edit .env with your existing Keycloak connection details.
npm run dev
```

Connect your MCP client to **`http://localhost:3000/mcp`** (or `<MCP_PUBLIC_URL>/mcp`).
Start the client's OAuth login, approve the consent page, then call `whoami`.

```json
{
  "subject": "your-keycloak-user-id",
  "email": "you@example.com"
}
```

For compiled execution:

```sh
npm run build
npm start
```

### Environment

| Variable | Meaning |
| --- | --- |
| `PORT` | Internal listening port; defaults to `3000` |
| `MCP_PUBLIC_URL` | Externally reachable service origin, without a path |
| `MCP_APP_NAME` | Optional display name for the browser pages and protected resource metadata |
| `MCP_UI_DIR` | Optional directory containing local browser page overrides |
| `KEYCLOAK_ISSUER` | Existing HTTPS realm issuer, e.g. `https://sso.example.com/realms/consumer` |
| `KEYCLOAK_CLIENT_ID` | Existing confidential client ID |
| `KEYCLOAK_CLIENT_SECRET` | Its secret |

Keycloak is treated as fixed. The existing client must already support the authorization-code flow,
client-secret authentication, and the callback **`<MCP_PUBLIC_URL>/callback`**.
Access tokens must already include `sub`, `exp`, `azp`, `typ: "Bearer"`, `email`, and `email_verified: true`.
The service requests the standard `openid profile email` scopes, not custom scopes.
Refresh availability and lifetimes are whatever the existing Keycloak setup provides.
If those existing capabilities are absent, the wrapper cannot enable them using the client secret.

Use HTTPS outside loopback development. Behind TLS termination, set `MCP_PUBLIC_URL` to the
external HTTPS origin; the service derives secure cookie settings from that configured URL.

### Customize the consent pages

The app serves plain HTML by default. To use the black-and-white card design in
[`branding/`](branding/), set `MCP_UI_DIR=./branding` in `.env` and restart the server.
You can edit those files or point `MCP_UI_DIR` at another directory. Paths are relative
to the server's working directory. Each missing file falls back to the built-in behavior.

| File | Controls | Template variables |
| --- | --- | --- |
| `consent.mustache` | The consent page body | `appName`, `title`, `clientName`, `redirectUri`, `permissionsSummary`, `allowLabel`, `denyLabel` |
| `continue.mustache` | The page body after Allow or Deny | `appName`, `title`, `message`, `allowed` (boolean), `automatic` (boolean), `continueLabel` |
| `styles.css` | Adds styling to both pages | — |
| `labels.json` | Overrides built-in button and link labels | — |

See the actual templates in [`branding/consent.mustache`](branding/consent.mustache)
and [`branding/continue.mustache`](branding/continue.mustache).

Place the required partial (`consentForm` or `continueLink`) exactly once outside Mustache
sections. The built-in controls expose `.actions`, `.button`, and `.primary` classes for styling.
To customize their labels, set any of these keys in `branding/labels.json`:

```json
{
  "allowLabel": "Connect",
  "denyLabel": "Cancel",
  "continueLabel": "Continue"
}
```

If you already have `.hbs` files, convert them to Mustache syntax and rename them to
`.mustache`. The old filenames are still recognized as a fallback, but Handlebars syntax
is no longer supported. Replace `{{#if allowed}}…{{/if}}` with `{{#allowed}}…{{/allowed}}`
and `{{#unless automatic}}…{{/unless}}` with `{{^automatic}}…{{/automatic}}`.
Move any partial label arguments into `labels.json`.

These files are trusted deployment configuration. Use `{{variables}}` for escaped text in
the page body. The app supplies the HTML shell, consent form and CSRF fields, continuation
link destination, and security headers. HTTP(S) destinations open automatically; IDE schemes
such as `vscode:` use the continuation link. Custom CSS is served locally; the pages do not
allow scripts or external assets.

## OAuth flow

```text
MCP client                    This service                         Keycloak
    |-- discover / register ------>|                                  |
    |-- /authorize + PKCE -------->|                                  |
    |                         show consent                            |
    |                         user allows                             |
    |                              |-- OIDC + separate PKCE --------->|
    |                              |                existing SSO login|
    |                              |<-- /callback + code -------------|
    |                              |-- code + verifier + secret ----->|
    |                              |<-- original Keycloak tokens -----|
    |<-- one-time MCP code --------|                                  |
    |-- /token + MCP verifier ---->|                                  |
    |<-- Keycloak access/refresh ---|                                  |
    |-- /mcp + bearer token ------>| local JWT verification            |
    |<-- whoami result ------------|                                  |
    |-- /token + refresh token --->|-- upstream refresh + secret ----->|
    |<-- Keycloak tokens ----------|<---------------------------------|
```

The SDK validates inbound PKCE. `openid-client` handles the separate outbound PKCE exchange,
OIDC state/nonce validation, and confidential-client authentication.
This does **not** cause two Microsoft logins; Keycloak uses its existing SSO behavior.

MCP-client registration happens **only in this service**, never in Keycloak.
The MCP client stores the actual Keycloak credentials and refreshes through this service.
Only refresh-token fingerprints and their MCP-client ownership are retained after code exchange.
If Keycloak rotates a refresh token, its ownership record is replaced.

### Routes

| Route | Responsibility |
| --- | --- |
| `/.well-known/oauth-protected-resource/mcp` | MCP resource discovery |
| `/.well-known/oauth-authorization-server` | Wrapper OAuth discovery |
| `POST /register` | Register an MCP client locally |
| `GET /authorize` | Validate OAuth request and show consent |
| `POST /consent` | Approve/deny; only approval creates upstream callback state |
| `GET /callback` | Exchange Keycloak code; create a one-time MCP code |
| `POST /token` | Exchange MCP code or refresh actual Keycloak tokens |
| `POST /mcp` | Authenticated, stateless MCP requests |

Consent HTML is escaped, CSRF-protected, and cannot be framed. Separate single-use,
browser-bound callback state is created only after approval. Production cookies use
`__Host-`, `Secure`, `HttpOnly`, and `SameSite=Lax`; loopback HTTP uses development cookies.
Redirects allow HTTPS, loopback HTTP, and explicit IDE schemes (`vscode`, `vscode-insiders`,
`cursor`, `windsurf`). Authorization redirects must match registered URIs; the SDK permits
different loopback ports for native clients.

## Code layout

```text
src/
  index.ts          Start service and discover Keycloak
  config.ts         Environment configuration
  app.ts            Express routes and bearer middleware
  mcp.ts            Stateless transport and the single whoami tool
  auth/
    provider.ts     SDK OAuthServerProvider, consent/callback handoff, grants
    keycloak.ts     openid-client calls and jose JWT verification
    consent.ts      HTML and browser-cookie helpers
    store.ts        Small expiring in-memory map
```

The SDK supplies the verified token to tool handlers as **`authInfo.token`** and the identity
as **`authInfo.extra`**. `whoami` never returns credentials. This is the point where a future
Consumer App tool would obtain a Portal Token and call internal services; no application
authorization is simulated in this example.

## Deliberate boundaries

- All state is in memory. Restarting clears registrations, pending handshakes, and refresh ownership.
  Consent/callback records expire after five minutes; MCP codes expire after two minutes.
- `/mcp` has no sessions or user-state lookup. `jose` caches Keycloak JWKS; a cold cache or
  signing-key rotation can require a network fetch, unlike normal warm verification.
- JWT checks cover signature, issuer, expiration, `azp`, access-token type, and verified email.
  No audience is invented or configured. **`azp` is not audience validation**; this example does
  not claim full MCP audience-binding compliance without examining the existing Keycloak `aud`.
- The demo accepts native/server-side MCP clients. Cross-origin browser access to `/mcp` is
  deliberately blocked; no broad browser CORS policy is added.
- No Keycloak lifespan changes, offline-token requests, or revocation endpoint are added.

## Verify

```sh
npm run typecheck
npm run build
```
