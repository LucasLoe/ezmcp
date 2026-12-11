# ezmcp

Framework-independent Keycloak OAuth 2.1 proxy for **MCP v2** (`@modelcontextprotocol/server` v2.4, 2026-07-28 stateless protocol + legacy fallback).

`ezmcp` provides a standard `Request → Response` handler for the full OAuth flow and the protected MCP endpoint. Your app supplies a confidential Keycloak client, registers its MCP tools, and mounts the handler.

- **MCP v2 native**: Uses `@modelcontextprotocol/server` to serve stateless `2026-07-28` calls with legacy 2025 fallback (`legacy: "reject"` enforces v2).
- **2-step OAuth proxy**: Inbound MCP client registration + PKCE + consent, outbound OIDC + separate PKCE + confidential-client auth to Keycloak.
- **Pass-through Keycloak credentials**: Forwards the original Keycloak access and refresh tokens to the MCP client and exposes the verified token (`ctx.http?.authInfo?.token`) and claims (`ctx.http?.authInfo?.extra`) inside MCP tool handlers.
- **Pluggable async `EzMcpKvStore`**: Bounded `MemoryKvStore` by default, or drop in Redis/Valkey/SQL for multi-instance deployments and persistent client registrations.
- **Configurable OAuth**: Scopes, optional JWT `audience` / `azp` / `email_verified` checks, `extractIdentity`, Keycloak client authentication, static or dynamic MCP client registration, TTLs, and an MCP origin allowlist.
- **Safe custom consent UI**: Escaped Mustache templates with AST validation, CSRF double-submit cookies, `X-Frame-Options: DENY`, CSP, and clickable continuation pages for IDE custom URI schemes (`vscode:`, `cursor:`, `windsurf:`, etc.).

Requires Node.js **22.13+**.

---

## Install

```sh
npm install ezmcp zod
```

---

## Quickstart

```ts
import { createEzMcp, loadEnvConfig } from "ezmcp";
import { z } from "zod";

const env = loadEnvConfig();

const ezmcp = await createEzMcp({
  ...env,
  appName: env.appName ?? "My App",
  server: { name: "my-mcp-server", version: "0.1.0" },
  setupServer(server) {
    server.registerTool(
      "whoami",
      {
        description: "Returns the authenticated user's subject and email.",
        outputSchema: z.object({ subject: z.string(), email: z.string() }),
      },
      async (ctx) => {
        const authInfo = ctx.http?.authInfo;
        const identity = {
          subject: z.string().parse(authInfo?.extra?.subject),
          email: z.string().parse(authInfo?.extra?.email),
        };
        // authInfo.token holds the verified Keycloak access token for downstream calls.
        return {
          content: [{ type: "text", text: JSON.stringify(identity) }],
          structuredContent: identity,
        };
      },
    );
  },
});

// Pass ezmcp.fetch to your host. Call ezmcp.close() on shutdown.
```

Mount `ezmcp.fetch` for the configured MCP path and the OAuth routes at the same public origin: `/.well-known/oauth-authorization-server`, `/.well-known/oauth-protected-resource/<mcp-path>`, `/authorize`, `/consent`, `/callback`, `/token`, and, when enabled, `/register` and `/_mcp-ui/styles.css`. Pass through the request body and stream the returned response, preserving separate `Set-Cookie` headers.

Note that `setupServer(server, ctx)` also receives MCP v2's `McpRequestContext` (`ctx.era`, `ctx.authInfo`, `ctx.requestInfo`) so you can dynamically register or scope tools per caller.

See the runnable [Node.js example](examples/consumer-app/) for hosting. Apply per-client rate limits for `/authorize`, `/token`, and `/register` at your host or reverse proxy.

---

## Using an External KV Store (e.g. Redis)

By default, `ezmcp` uses a bounded in-memory store (`MemoryKvStore`, max 10,000 entries). For multi-replica deployments or persistence across restarts, pass any implementation of `EzMcpKvStore`:

```ts
export interface EzMcpKvStore {
  get(key: string): Promise<string | undefined> | string | undefined;
  set(key: string, value: string, ttlMs?: number): Promise<void> | void;
  delete(key: string): Promise<void> | void;
  take(key: string): Promise<string | undefined> | string | undefined;
}
```

Implementing `take` atomically (for example Redis `GETDEL`) prevents concurrent redemption of single-use consent tokens, callback states, and authorization codes across instances.

### Example `ioredis` adapter

```ts
import Redis from "ioredis";
import { createEzMcp, type EzMcpKvStore } from "ezmcp";

const redis = new Redis(process.env.REDIS_URL!);

const redisStore: EzMcpKvStore = {
  async get(key) {
    return (await redis.get(key)) ?? undefined;
  },
  async set(key, value, ttlMs) {
    if (ttlMs !== undefined) {
      await redis.set(key, value, "PX", Math.ceil(ttlMs));
    } else {
      await redis.set(key, value);
    }
  },
  async delete(key) {
    await redis.del(key);
  },
  async take(key) {
    return (await redis.getdel(key)) ?? undefined;
  },
};

const ezmcp = await createEzMcp({
  // ...
  store: redisStore,
  storeKeyPrefix: "ezmcp:prod:",
});
```

---

## Configuration Reference

`createEzMcp(options)` accepts `EzMcpOptions` and resolves to `{ fetch, close }`. It replaces `createEzMcpApp()` and `startEzMcp()`; the caller owns the listener, proxy settings, and health routes. Call `close()` to tear down active MCP v2 streams.

### Core options

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `publicUrl` | `string \| URL` | — | Externally reachable origin (no path/query/hash). Must be HTTPS outside loopback (`localhost`, `127.0.0.1`). |
| `mcpPath` | `string` | `"/mcp"` | Route path for the MCP endpoint. |
| `appName` | `string` | `"MCP Server"` | Display name in protected-resource metadata and consent pages. |
| `server` | `{ name: string; version: string }` | — | MCP server implementation identity. |
| `setupServer` | `(server: McpServer, ctx: McpRequestContext) => void \| Promise<void>` | — | Registers tools, resources, and prompts on each request's fresh `McpServer`. |
| `mcp` | `EzMcpProtocolOptions` | `{}` | Pass `serverOptions` to `new McpServer` and `handlerOptions` to the SDK's `createMcpHandler` (e.g. `legacy`, `responseMode`, or `maxRequestBodySize` in bytes, default `1048576`). |
| `keycloak` | `KeycloakConfig \| Keycloak` | — | Keycloak settings or a custom/mocked `Keycloak` instance. |
| `store` | `EzMcpKvStore` | `MemoryKvStore` | Backing KV store for dynamic clients, handshakes, codes, and refresh-token ownership. |
| `storeKeyPrefix` | `string` | `"ezmcp:"` | Key prefix used inside `store`. |
| `now` | `() => number` | `Date.now` | Clock function (mainly for testing). |

### `keycloak` (`KeycloakConfig`)

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `issuer` | `string \| URL` | — | HTTPS Keycloak realm issuer URL (e.g. `https://sso.example.com/realms/consumer`). |
| `clientId` | `string` | — | Confidential Keycloak client ID. |
| `clientSecret` | `string` | — | Confidential Keycloak client secret. |
| `clientAuthMethod` | `"client_secret_basic" \| "client_secret_post"` | `"client_secret_basic"` | Token endpoint client authentication method. |
| `audience` | `string \| string[]` | `undefined` | Optional expected JWT `aud` claim(s). |
| `expectedAzp` | `string \| false` | `clientId` | Required `azp` claim value, or `false` to disable the `azp` check. |
| `requireVerifiedEmail` | `boolean` | `true` | Require `email` and `email_verified === true` claims on access tokens. |
| `algorithms` | `JWSAlgorithm[]` | Asymmetric RSA/PSS/EC/EdDSA allowlist | Allowed JWT signing algorithms. |
| `extractIdentity` | `(payload: JWTPayload) => Record<string, unknown>` | `{ subject: sub, email }` | Maps verified JWT claims into `ctx.http?.authInfo?.extra`. Throw an `OAuthError` (`InvalidToken` / `InsufficientScope` / `ServerError`) or any `Error` to reject invalid claims. |

### `oauth` (`EzMcpOAuthOptions`)

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `scopes` | `string[]` | `["openid", "profile", "email"]` | Allowed OIDC scopes advertised and accepted by `/authorize` (must include `"openid"`). |
| `defaultScopes` | `string[]` | same as `scopes` | Scopes requested when the MCP client omits `scope` (must include `"openid"`). |
| `allowedRedirectSchemes` | `string[]` | `["vscode:", "vscode-insiders:", "cursor:", "windsurf:"]` | Allowed custom URI schemes for client `redirect_uris` (HTTPS and loopback HTTP are always allowed). |
| `allowDynamicClientRegistration` | `boolean` | `true` | Enable `POST /register`. Set to `false` to use only `staticClients`. |
| `staticClients` | `OAuthClientInformationFull[]` | `[]` | Pre-registered OAuth clients (checked before `store`). |
| `maxClientNameLength` | `number` | `120` | Maximum `client_name` length accepted during dynamic registration. |
| `clientTtlMs` | `number \| null` | 30 days | TTL for dynamically registered clients (`null` for no expiration). |
| `handshakeTtlMs` | `number` | 5 minutes | TTL for consent and upstream callback state. |
| `codeTtlMs` | `number` | 2 minutes | TTL for one-time MCP authorization codes. |

### `ui` (`EzMcpUiOptions`)

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `directory` | `string` | `undefined` | Optional directory with `consent.mustache`, `continue.mustache`, `styles.css`, and `labels.json`. |
| `permissionsSummary` | `string` | Built-in summary | Custom summary paragraph shown on the consent page. |

Custom templates in `ui.directory` use escaped Mustache variables (`{{var}}`) and sections (`{{#var}}` / `{{^var}}`) validated against an AST allowlist:
- `consent.mustache`: must include `{{> consentForm}}` once at top level; allowed variables: `appName`, `title`, `permissionsSummary`, `clientName`, `redirectUri`, `allowLabel`, `denyLabel`.
- `continue.mustache`: must include `{{> continueLink}}` once at top level; allowed variables: `appName`, `title`, `message`, `allowed`, `automatic`, `continueLabel`.
- `labels.json`: optional JSON object with non-empty strings for `allowLabel`, `denyLabel`, and/or `continueLabel`.
- `styles.css`: served at `/_mcp-ui/styles.css` and linked when present.

### `http` (`EzMcpHttpOptions`)

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `allowedOrigins` | `string[]` | `[publicUrl.origin]` | Allowed `Origin` headers for `/mcp` requests (requests with no `Origin` header are permitted). |

---

## `loadEnvConfig` Environment Variables

| Variable | Required | Default | Maps to |
| --- | --- | --- | --- |
| `MCP_PUBLIC_URL` | No | `http://localhost:3000` | `publicUrl` |
| `MCP_PATH` | No | `/mcp` | `mcpPath` |
| `MCP_APP_NAME` | No | — | `appName` |
| `MCP_UI_DIR` | No | — | `ui.directory` |
| `KEYCLOAK_ISSUER` | Yes | — | `keycloak.issuer` |
| `KEYCLOAK_CLIENT_ID` | Yes | — | `keycloak.clientId` |
| `KEYCLOAK_CLIENT_SECRET` | Yes | — | `keycloak.clientSecret` |
| `KEYCLOAK_SCOPES` | No | — | `oauth.scopes` (whitespace-separated) |
| `KEYCLOAK_AUDIENCE` | No | — | `keycloak.audience` (comma-separated) |

---

## OAuth Flow

```text
MCP client                    ezmcp server                         Keycloak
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
    |<-- MCP v2 tool result -------| (2026-07-28 or 2025 fallback)    |
    |-- /token + refresh token --->|-- upstream refresh + secret ----->|
    |<-- Keycloak tokens ----------|<---------------------------------|
```

## Security & Architecture Notes

- **Pass-through token model**: `ezmcp` forwards the original Keycloak `access_token` and `refresh_token` to the MCP client. If your Keycloak tokens include a service-specific `aud`, configure `keycloak.audience` to enforce audience validation.
- **Confused-deputy defense**: Every interactive authorization displays a CSRF-protected, non-frameable (`X-Frame-Options: DENY`, `frame-ancestors 'none'`) consent screen showing the client name and redirect destination before creating a separate single-use, browser-bound upstream transaction.
- **Redirect handling**: Non-HTTP(S) IDE redirects (`vscode:`, `cursor:`, `windsurf:`, etc.) render a continuation HTML page with a clickable button instead of issuing a raw `302` redirect.

---

## Development & Tests

```sh
npm install
npm run typecheck
npm run build
npm test
```
