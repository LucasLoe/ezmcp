import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { describe, it } from "node:test";
import { AuthorizationResponseError, ResponseBodyError } from "openid-client";
import {
  CLIENT_CAPABILITIES_META_KEY,
  CLIENT_INFO_META_KEY,
  PROTOCOL_VERSION_META_KEY,
  SERVER_INFO_META_KEY,
} from "@modelcontextprotocol/server";
import { z } from "zod";
import {
  createEzMcp,
  OAuthError,
  OAuthErrorCode,
  redirectUriMatches,
  verifyS256Pkce,
  type EzMcp,
  type EzMcpKvStore,
  type Keycloak,
  type KeycloakTokens,
  type UpstreamTransaction,
} from "../src/index.js";

const MODERN_PROTOCOL_VERSION = "2026-07-28";
const base = "http://localhost:3000";

function requestWith(ezMcp: EzMcp) {
  return (input: string | URL, init?: RequestInit) => ezMcp.fetch(new Request(input, init));
}

function modernMeta(protocolVersion = MODERN_PROTOCOL_VERSION) {
  return {
    [PROTOCOL_VERSION_META_KEY]: protocolVersion,
    [CLIENT_INFO_META_KEY]: { name: "test-v2-client", version: "2.0.0" },
    [CLIENT_CAPABILITIES_META_KEY]: {},
  };
}

function createAsyncRedisLikeStore(now: () => number): EzMcpKvStore & { keys(): string[] } {
  const data = new Map<string, { value: string; expiresAt?: number }>();
  const tick = () => new Promise<void>((resolve) => setTimeout(resolve, 1));

  const readLive = (key: string): string | undefined => {
    const entry = data.get(key);
    if (!entry) return undefined;
    if (entry.expiresAt !== undefined && entry.expiresAt <= now()) {
      data.delete(key);
      return undefined;
    }
    return entry.value;
  };

  return {
    keys: () => [...data.keys()],
    async get(key) {
      await tick();
      return readLive(key);
    },
    async set(key, value, ttlMs) {
      await tick();
      assert.ok(ttlMs === undefined || Number.isFinite(ttlMs), "ttlMs must never be Infinity");
      data.set(key, {
        value,
        expiresAt: ttlMs !== undefined ? now() + ttlMs : undefined,
      });
    },
    async delete(key) {
      await tick();
      data.delete(key);
    },
    async take(key) {
      await tick();
      const value = readLive(key);
      data.delete(key);
      return value;
    },
  };
}

function decodeHtml(value: string): string {
  return value.replace(/&#x2F;/g, "/").replace(/&#x3D;/g, "=").replace(/&amp;/g, "&");
}

function pkcePair() {
  const verifier = "verifier-secret-value-at-least-43-characters-long";
  const challenge = createHash("sha256").update(verifier).digest("base64url");
  return { verifier, challenge };
}

async function readMcpRpc<T>(res: Response): Promise<T> {
  const ct = res.headers.get("content-type") ?? "";
  if (ct.includes("application/json")) {
    return (await res.json()) as T;
  }
  const text = await res.text();
  const dataLine = text.split("\n").find((line) => line.startsWith("data: "));
  assert.ok(dataLine, `Expected JSON or SSE data line, got: ${text}`);
  return JSON.parse(dataLine.slice("data: ".length)) as T;
}

describe("OAuth router helpers", () => {
  it("validates PKCE S256 verifiers and RFC 8252 loopback redirect URIs", () => {
    const { verifier, challenge } = pkcePair();
    assert.equal(verifyS256Pkce(verifier, challenge), true);
    assert.equal(verifyS256Pkce("short", challenge), false);
    assert.equal(verifyS256Pkce(`${verifier}!invalid`, challenge), false);
    assert.equal(verifyS256Pkce("wrong-verifier-value-at-least-43-characters-long", challenge), false);

    assert.equal(redirectUriMatches("http://localhost:54321/cb", "http://localhost:8080/cb"), true);
    assert.equal(redirectUriMatches("http://127.0.0.1:54321/cb", "http://127.0.0.1:8080/cb"), true);
    assert.equal(redirectUriMatches("http://localhost:54321/cb", "http://127.0.0.1:8080/cb"), false);
    assert.equal(redirectUriMatches("http://user:pass@localhost:8080/cb", "http://localhost:8080/cb"), false);
    assert.equal(redirectUriMatches("http://localhost:8080/cb#frag", "http://localhost:8080/cb"), false);
    assert.equal(redirectUriMatches("https://app.example.com/cb", "https://app.example.com/cb"), true);
    assert.equal(redirectUriMatches("https://app.example.com:8443/cb", "https://app.example.com/cb"), false);
    assert.equal(redirectUriMatches("vscode://localhost:9999/cb", "vscode://localhost:8080/cb"), false);
    assert.equal(redirectUriMatches("https://localhost:9999/cb", "https://localhost:8080/cb"), false);
  });
});

describe("ezmcp end-to-end (MCP v2)", () => {
  it("runs full OAuth + MCP v2 (2026-07-28 + legacy fallback) with async external KV store", async () => {
    let currentTime = Date.now();
    const now = () => currentTime;
    const kvStore = createAsyncRedisLikeStore(now);

    let lastAuthTx: UpstreamTransaction | undefined;
    let lastRefreshScopes: string[] | undefined;
    let refreshCalls = 0;
    let failRefreshInvalidGrant = false;
    const observedEras: string[] = [];

    const mockKeycloak: Keycloak = {
      async authorizationUrl(tx) {
        lastAuthTx = tx;
        return new URL(`https://sso.example.com/auth?state=${tx.state}`);
      },
      async exchangeCode() {
        return {
          access_token: "kc-access-1",
          token_type: "Bearer",
          expires_in: 300,
          refresh_token: "kc-refresh-1",
          refresh_expires_in: 0,
          scope: "openid profile email portal:read roles acr",
        };
      },
      async refresh(_rt, scopes) {
        refreshCalls++;
        lastRefreshScopes = scopes;
        if (failRefreshInvalidGrant) {
          throw new ResponseBodyError("invalid_grant", {
            cause: { error: "invalid_grant" },
            response: new Response(JSON.stringify({ error: "invalid_grant" }), { status: 400 }),
          });
        }
        return {
          access_token: `kc-access-${refreshCalls + 1}`,
          token_type: "Bearer",
          expires_in: 300,
          refresh_token: `kc-refresh-${refreshCalls + 1}`,
          refresh_expires_in: 0,
          scope: (scopes ?? ["openid", "portal:read"]).join(" "),
        };
      },
      async verifyAccessToken(token) {
        if (!token.startsWith("kc-access-")) {
          throw new OAuthError(OAuthErrorCode.InvalidToken, "Bad token");
        }
        return {
          token,
          clientId: "kc-client",
          expiresAt: Math.floor(currentTime / 1000) + 300,
          scopes: ["openid", "portal:read"],
          extra: { subject: "user-123", email: "alice@example.com" },
        };
      },
    };

    const ezMcp = await createEzMcp({
      publicUrl: base,
      appName: "Portal MCP",
      server: { name: "portal-mcp", version: "2.0.0" },
      setupServer(server, ctx) {
        observedEras.push(ctx.era);
        server.registerTool(
          "whoami",
          {
            description: "Return caller identity",
            outputSchema: z.object({ subject: z.string(), email: z.string(), era: z.string() }),
          },
          async (toolCtx) => {
            const authInfo = toolCtx.http?.authInfo;
            const identity = {
              subject: z.string().parse(authInfo?.extra?.subject),
              email: z.string().parse(authInfo?.extra?.email),
              era: ctx.era,
            };
            return {
              content: [{ type: "text", text: JSON.stringify(identity) }],
              structuredContent: identity,
            };
          },
        );
      },
      keycloak: mockKeycloak,
      store: kvStore,
      storeKeyPrefix: "test:",
      oauth: {
        scopes: ["openid", "email", "portal:read"],
        defaultScopes: ["openid", "portal:read"],
      },
      now,
    });

    const fetch = requestWith(ezMcp);
    try {
      const prmRes = await fetch(`${base}/.well-known/oauth-protected-resource/mcp`);
      assert.equal(prmRes.status, 200);
      const prm = (await prmRes.json()) as { scopes_supported: string[]; resource_name: string };
      assert.deepEqual(prm.scopes_supported, ["openid", "email", "portal:read"]);
      assert.equal(prm.resource_name, "Portal MCP");

      // Dynamic registration stored in external KV store
      const regRes = await fetch(`${base}/register`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          redirect_uris: ["http://localhost:9999/cb"],
          token_endpoint_auth_method: "none",
          client_name: "Demo Client",
        }),
      });
      assert.equal(regRes.status, 201);
      const client = (await regRes.json()) as { client_id: string };
      assert.ok(kvStore.keys().includes(`test:client:${client.client_id}`));

      // Authorize with trailing slash on resource and requested custom scopes
      const { verifier, challenge } = pkcePair();
      const authUrl = new URL(`${base}/authorize`);
      authUrl.searchParams.set("client_id", client.client_id);
      authUrl.searchParams.set("redirect_uri", "http://localhost:9999/cb");
      authUrl.searchParams.set("response_type", "code");
      authUrl.searchParams.set("code_challenge", challenge);
      authUrl.searchParams.set("code_challenge_method", "S256");
      authUrl.searchParams.set("scope", "openid portal:read");
      authUrl.searchParams.set("resource", "http://localhost:3000/mcp/");
      authUrl.searchParams.set("state", "client-state");

      const authRes = await fetch(authUrl);
      assert.equal(authRes.status, 200);
      const consentCookie = authRes.headers.getSetCookie()[0]!.split(";")[0]!;
      const consentHtml = await authRes.text();
      const consentId = consentHtml.match(/name="consentId" value="([^"]+)"/)![1]!;
      const csrfToken = consentHtml.match(/name="csrfToken" value="([^"]+)"/)![1]!;

      const consentForm = new URLSearchParams({ consentId, csrfToken, decision: "allow" });
      const missingConsentCookie = await fetch(`${base}/consent`, { method: "POST", body: consentForm });
      assert.equal(missingConsentCookie.status, 403);

      // Consent POST -> continuation to Keycloak
      const consentRes = await fetch(`${base}/consent`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded", Cookie: consentCookie },
        body: consentForm,
      });
      assert.equal(consentRes.status, 200);
      assert.deepEqual(lastAuthTx?.scopes, ["openid", "portal:read"]);
      assert.equal(consentRes.headers.getSetCookie().length, 2);
      assert.ok(consentRes.headers.getSetCookie().some((cookie) =>
        cookie.startsWith(`${consentCookie.split("=")[0]}=;`) && cookie.includes("Max-Age=0"),
      ));
      const cbCookie = consentRes.headers
        .getSetCookie()
        .find((c) => c.includes("callback-"))!
        .split(";")[0]!;

      // Upstream callback -> 302 to client with one-time MCP code
      const callbackUrl = `${base}/callback?state=${lastAuthTx!.state}&code=kc-code`;
      assert.equal((await fetch(callbackUrl)).status, 400);
      const cbRes = await fetch(callbackUrl, {
        headers: { Cookie: cbCookie },
        redirect: "manual",
      });
      assert.equal(cbRes.status, 302);
      const mcpCode = new URL(cbRes.headers.get("location")!).searchParams.get("code")!;

      // Token exchange
      const tokRes = await fetch(`${base}/token`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          client_id: client.client_id,
          code: mcpCode,
          code_verifier: verifier,
          redirect_uri: "http://localhost:9999/cb",
        }),
      });
      assert.equal(tokRes.status, 200);
      const tokens = (await tokRes.json()) as KeycloakTokens;
      assert.equal(tokens.access_token, "kc-access-1");
      assert.equal(tokens.refresh_token, "kc-refresh-1");

      // Single-use code replay fails
      const replayRes = await fetch(`${base}/token`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          client_id: client.client_id,
          code: mcpCode,
          code_verifier: verifier,
          redirect_uri: "http://localhost:9999/cb",
        }),
      });
      assert.equal(replayRes.status, 400);

      // 1. Modern MCP v2 (2026-07-28): server/discover + direct tools/call without initialize
      const discoverRes = await fetch(`${base}/mcp`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${tokens.access_token}`,
          "Content-Type": "application/json",
          Accept: "application/json, text/event-stream",
          "MCP-Protocol-Version": MODERN_PROTOCOL_VERSION,
          "Mcp-Method": "server/discover",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "server/discover",
          params: { _meta: modernMeta() },
        }),
      });
      assert.equal(discoverRes.status, 200);
      const discoverJson = (await discoverRes.json()) as {
        result: {
          supportedVersions: string[];
          _meta: Record<string, unknown>;
        };
      };
      assert.ok(discoverJson.result.supportedVersions.includes(MODERN_PROTOCOL_VERSION));
      assert.deepEqual(discoverJson.result._meta[SERVER_INFO_META_KEY], {
        name: "portal-mcp",
        version: "2.0.0",
      });

      const v2CallRes = await fetch(`${base}/mcp`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${tokens.access_token}`,
          "Content-Type": "application/json",
          Accept: "application/json, text/event-stream",
          "MCP-Protocol-Version": MODERN_PROTOCOL_VERSION,
          "Mcp-Method": "tools/call",
          "Mcp-Name": "whoami",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: {
            name: "whoami",
            arguments: {},
            _meta: modernMeta(),
          },
        }),
      });
      assert.equal(v2CallRes.status, 200);
      const v2Rpc = (await v2CallRes.json()) as {
        result: { structuredContent: { subject: string; email: string; era: string } };
      };
      assert.deepEqual(v2Rpc.result.structuredContent, {
        subject: "user-123",
        email: "alice@example.com",
        era: "modern",
      });

      // 2. Legacy 2025 fallback on the same endpoint
      const legacyInitRes = await fetch(`${base}/mcp`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${tokens.access_token}`,
          "Content-Type": "application/json",
          Accept: "application/json, text/event-stream",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 3,
          method: "initialize",
          params: {
            protocolVersion: "2025-03-26",
            capabilities: {},
            clientInfo: { name: "legacy-client", version: "1.0.0" },
          },
        }),
      });
      assert.equal(legacyInitRes.status, 200);

      const legacyCallRes = await fetch(`${base}/mcp`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${tokens.access_token}`,
          "Content-Type": "application/json",
          Accept: "application/json, text/event-stream",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 4,
          method: "tools/call",
          params: { name: "whoami", arguments: {} },
        }),
      });
      assert.equal(legacyCallRes.status, 200);
      const legacyRpc = await readMcpRpc<{
        result: { structuredContent: { subject: string; email: string; era: string } };
      }>(legacyCallRes);
      assert.deepEqual(legacyRpc.result.structuredContent, {
        subject: "user-123",
        email: "alice@example.com",
        era: "legacy",
      });
      assert.ok(observedEras.includes("modern"));
      assert.ok(observedEras.includes("legacy"));

      // Advance clock by 5 hours; refresh_expires_in: 0 keeps token alive,
      // but extra Keycloak scopes ("roles", "profile") are clamped out
      currentTime += 5 * 3600_000;
      const expandRes = await fetch(`${base}/token`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "refresh_token",
          client_id: client.client_id,
          refresh_token: tokens.refresh_token!,
          scope: "openid roles",
        }),
      });
      assert.equal(expandRes.status, 400);
      assert.equal(((await expandRes.json()) as { error: string }).error, "invalid_scope");

      // Narrow scope on refresh
      const refreshOkRes = await fetch(`${base}/token`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "refresh_token",
          client_id: client.client_id,
          refresh_token: tokens.refresh_token!,
          scope: "openid",
        }),
      });
      assert.equal(refreshOkRes.status, 200);
      const refreshed = (await refreshOkRes.json()) as KeycloakTokens;
      assert.equal(refreshed.refresh_token, "kc-refresh-2");

      // Narrowed refresh token rejects portal:read
      const expandAfterNarrow = await fetch(`${base}/token`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "refresh_token",
          client_id: client.client_id,
          refresh_token: refreshed.refresh_token!,
          scope: "openid portal:read",
        }),
      });
      assert.equal(expandAfterNarrow.status, 400);

      // Omitting scope on subsequent refresh preserves narrowed scopes instead of re-expanding
      const refreshOmitScopeRes = await fetch(`${base}/token`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "refresh_token",
          client_id: client.client_id,
          refresh_token: refreshed.refresh_token!,
        }),
      });
      assert.equal(refreshOmitScopeRes.status, 200);
      assert.deepEqual(lastRefreshScopes, ["openid"]);
      const refreshedAgain = (await refreshOmitScopeRes.json()) as KeycloakTokens;
      assert.equal(refreshedAgain.refresh_token, "kc-refresh-3");

      const expandAfterOmittedScope = await fetch(`${base}/token`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "refresh_token",
          client_id: client.client_id,
          refresh_token: refreshedAgain.refresh_token!,
          scope: "openid portal:read",
        }),
      });
      assert.equal(expandAfterOmittedScope.status, 400);

      // invalid_grant evicts refresh token so a retry never hits Keycloak again
      const callsBeforeFail = refreshCalls;
      failRefreshInvalidGrant = true;
      const fail1 = await fetch(`${base}/token`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "refresh_token",
          client_id: client.client_id,
          refresh_token: refreshedAgain.refresh_token!,
        }),
      });
      assert.equal(fail1.status, 400);
      const fail2 = await fetch(`${base}/token`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "refresh_token",
          client_id: client.client_id,
          refresh_token: refreshedAgain.refresh_token!,
        }),
      });
      assert.equal(fail2.status, 400);
      assert.equal(refreshCalls, callsBeforeFail + 1);
    } finally {
      await ezMcp.close();
    }
  });

  it("supports strict MCP v2 mode (legacy: 'reject') while serving modern 2026-07-28 requests", async () => {
    const mockKeycloak: Keycloak = {
      async authorizationUrl(tx) {
        return new URL(`https://sso.example.com/auth?state=${tx.state}`);
      },
      async exchangeCode() {
        throw new Error("unused");
      },
      async refresh() {
        throw new Error("unused");
      },
      async verifyAccessToken(token) {
        return {
          token,
          clientId: "kc-client",
          expiresAt: Math.floor(Date.now() / 1000) + 300,
          scopes: ["openid"],
          extra: { subject: "u1", email: "u1@example.com" },
        };
      },
    };

    const ezMcp = await createEzMcp({
      publicUrl: base,
      mcpPath: "/api/mcp/",
      server: { name: "strict-v2", version: "2.0.0" },
      mcp: { handlerOptions: { legacy: "reject" } },
      setupServer(server) {
        server.registerTool(
          "ping_id",
          {
            description: "Echo user subject",
            outputSchema: z.object({ subject: z.string() }),
          },
          async (ctx) => {
            const subject = z.string().parse(ctx.http?.authInfo?.extra?.subject);
            return {
              content: [{ type: "text", text: subject }],
              structuredContent: { subject },
            };
          },
        );
      },
      keycloak: mockKeycloak,
    });

    const fetch = requestWith(ezMcp);
    try {
      const metadata = await fetch(`${base}/.well-known/oauth-protected-resource/api/mcp`);
      assert.equal(metadata.status, 200);
      assert.equal((await metadata.json() as { resource: string }).resource, `${base}/api/mcp`);

      // Legacy 2025 initialize is rejected
      const legacyRes = await fetch(`${base}/api/mcp`, {
        method: "POST",
        headers: {
          Authorization: "Bearer valid",
          "Content-Type": "application/json",
          Accept: "application/json, text/event-stream",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "initialize",
          params: {
            protocolVersion: "2025-03-26",
            capabilities: {},
            clientInfo: { name: "legacy", version: "1.0.0" },
          },
        }),
      });
      const legacyBody = (await legacyRes.json()) as { error?: { code: number; message: string } };
      assert.ok(legacyBody.error);

      // Modern 2026-07-28 request succeeds
      const modernRes = await fetch(`${base}/api/mcp/`, {
        method: "POST",
        headers: {
          Authorization: "Bearer valid",
          "Content-Type": "application/json",
          Accept: "application/json, text/event-stream",
          "MCP-Protocol-Version": MODERN_PROTOCOL_VERSION,
          "Mcp-Method": "tools/call",
          "Mcp-Name": "ping_id",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: {
            name: "ping_id",
            arguments: {},
            _meta: modernMeta(),
          },
        }),
      });
      assert.equal(modernRes.status, 200);
      const modernBody = (await modernRes.json()) as {
        result: { structuredContent: { subject: string } };
      };
      assert.deepEqual(modernBody.result.structuredContent, { subject: "u1" });
    } finally {
      await ezMcp.close();
    }
  });

  it("enforces staticClients, disabled DCR, allowedOrigins, and body limits, and serves IDE callback pages", async () => {
    let exchangeMode: "ok" | "access_denied" | "network_error" = "ok";
    const mockKeycloak: Keycloak = {
      async authorizationUrl(tx) {
        return new URL(`https://sso.example.com/auth?state=${tx.state}`);
      },
      async exchangeCode() {
        if (exchangeMode === "access_denied") {
          throw new AuthorizationResponseError("denied", {
            cause: new URLSearchParams({ error: "access_denied" }),
          });
        }
        if (exchangeMode === "network_error") {
          throw new TypeError("network failed");
        }
        return {
          access_token: "kc-at",
          token_type: "Bearer",
          expires_in: 300,
        };
      },
      async refresh() {
        throw new Error("unused");
      },
      async verifyAccessToken(token) {
        if (token === "bad") throw new OAuthError(OAuthErrorCode.InvalidToken, "invalid");
        if (token === "boom") throw new OAuthError(OAuthErrorCode.ServerError, "jwks down");
        return {
          token,
          clientId: "static-ide",
          expiresAt: Math.floor(Date.now() / 1000) + 300,
          scopes: ["openid"],
          extra: { subject: "s1", email: "s1@example.com" },
        };
      },
    };

    const ezMcp = await createEzMcp({
      publicUrl: base,
      server: { name: "static-mcp", version: "2.0.0" },
      setupServer() {},
      keycloak: mockKeycloak,
      oauth: {
        allowDynamicClientRegistration: false,
        staticClients: [
          {
            client_id: "static-ide",
            redirect_uris: ["vscode://acme.ext/cb"],
            token_endpoint_auth_method: "none",
            client_name: "Static IDE",
          },
        ],
      },
      mcp: { handlerOptions: { maxRequestBodySize: 100 } },
      http: { allowedOrigins: ["https://allowed.example.com"] },
    });

    const fetch = requestWith(ezMcp);
    const origErr = console.error;
    console.error = () => {};
    try {
      // Metadata omits registration_endpoint and POST /register is disabled
      const asMetaRes = await fetch(`${base}/.well-known/oauth-authorization-server`);
      assert.equal(asMetaRes.status, 200);
      const asMeta = (await asMetaRes.json()) as { issuer: string; registration_endpoint?: string };
      assert.equal(asMeta.issuer, "http://localhost:3000");
      assert.equal(asMeta.registration_endpoint, undefined);
      const regDisabledRes = await fetch(`${base}/register`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ redirect_uris: ["http://localhost:9999/cb"] }),
      });
      assert.equal(regDisabledRes.status, 404);

      // Origin allowlist & 413 body limit
      const badOriginRes = await fetch(`${base}/mcp`, {
        method: "POST",
        headers: { Origin: "https://evil.example.com" },
      });
      assert.equal(badOriginRes.status, 403);

      const bigBodyRes = await fetch(`${base}/mcp`, {
        method: "POST",
        headers: {
          Origin: "https://allowed.example.com",
          Authorization: "Bearer good-token",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ pad: "x".repeat(500) }),
      });
      assert.equal(bigBodyRes.status, 413);
      assert.equal((await bigBodyRes.json() as { error: { code: number } }).error.code, -32000);

      // IDE continuation pages on /callback (success, access_denied, server_error)
      const { challenge } = pkcePair();
      const runIdeCallback = async (mode: typeof exchangeMode) => {
        exchangeMode = mode;
        const authUrl = new URL(`${base}/authorize`);
        authUrl.searchParams.set("client_id", "static-ide");
        authUrl.searchParams.set("redirect_uri", "vscode://acme.ext/cb");
        authUrl.searchParams.set("response_type", "code");
        authUrl.searchParams.set("code_challenge", challenge);
        authUrl.searchParams.set("code_challenge_method", "S256");
        authUrl.searchParams.set("state", "st");
        const authRes = await fetch(authUrl);
        assert.equal(authRes.status, 200);
        const c1 = authRes.headers.getSetCookie()[0]!.split(";")[0]!;
        const html = await authRes.text();
        const consentId = html.match(/name="consentId" value="([^"]+)"/)![1]!;
        const csrfToken = html.match(/name="csrfToken" value="([^"]+)"/)![1]!;

        const consentRes = await fetch(`${base}/consent`, {
          method: "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded", Cookie: c1 },
          body: new URLSearchParams({ consentId, csrfToken, decision: "allow" }),
        });
        assert.equal(consentRes.status, 200);
        const c2 = consentRes.headers
          .getSetCookie()
          .find((c) => c.includes("callback-"))!
          .split(";")[0]!;
        const kcState = c2.split("callback-")[1]!.split("=")[0]!;
        return fetch(`${base}/callback?state=${kcState}&code=k`, {
          headers: { Cookie: c2 },
          redirect: "manual",
        });
      };

      const okCb = await runIdeCallback("ok");
      assert.equal(okCb.status, 200);
      const okHtml = await okCb.text();
      assert.ok(okHtml.includes("<title>Sign-in complete</title>"));
      assert.ok(!okHtml.includes("http-equiv=\"refresh\""));
      const okHref = decodeHtml(okHtml.match(/<a class="button primary" href="([^"]+)"/)![1]!);
      assert.ok(new URL(okHref).searchParams.get("code"));

      const deniedCb = await runIdeCallback("access_denied");
      assert.equal(deniedCb.status, 200);
      const deniedHtml = await deniedCb.text();
      assert.ok(deniedHtml.includes("<title>Access denied</title>"));
      const deniedHref = decodeHtml(deniedHtml.match(/<a class="button primary" href="([^"]+)"/)![1]!);
      assert.equal(new URL(deniedHref).searchParams.get("error"), "access_denied");

      const errCb = await runIdeCallback("network_error");
      assert.equal(errCb.status, 200);
      const errHtml = await errCb.text();
      assert.ok(errHtml.includes("<title>Sign-in failed</title>"));
      const errHref = decodeHtml(errHtml.match(/<a class="button primary" href="([^"]+)"/)![1]!);
      assert.equal(new URL(errHref).searchParams.get("error"), "server_error");
    } finally {
      console.error = origErr;
      await ezMcp.close();
    }
  });

  it("enforces maxClientNameLength during dynamic registration", async () => {
    const mockKeycloak: Keycloak = {
      async authorizationUrl() {
        return new URL("https://sso.example.com/auth");
      },
      async exchangeCode() {
        throw new Error("unused");
      },
      async refresh() {
        throw new Error("unused");
      },
      async verifyAccessToken() {
        throw new Error("unused");
      },
    };
    const ezMcp = await createEzMcp({
      publicUrl: base,
      server: { name: "len-mcp", version: "2.0.0" },
      setupServer() {},
      keycloak: mockKeycloak,
      oauth: { maxClientNameLength: 10 },
    });
    const fetch = requestWith(ezMcp);
    try {
      const res = await fetch(`${base}/register`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          redirect_uris: ["http://localhost:9999/cb"],
          client_name: "Name Longer Than 10",
        }),
      });
      assert.equal(res.status, 400);
      assert.equal(((await res.json()) as { error: string }).error, "invalid_client_metadata");

      const oversized = await fetch(`${base}/register`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ client_name: "x".repeat(64 * 1024) }),
      });
      assert.equal(oversized.status, 413);
    } finally {
      await ezMcp.close();
    }
  });

  it("handles /mcp CORS, /authorize error redirects, and InvalidToken refresh mapping", async () => {
    const now = () => Date.now();
    const kvStore = createAsyncRedisLikeStore(now);
    let lastTx: UpstreamTransaction | undefined;
    let refreshCalls = 0;

    await kvStore.set(
      "cors:client:persisted-bad",
      JSON.stringify({
        client_id: "persisted-bad",
        redirect_uris: ["legacyapp://cb"],
        token_endpoint_auth_method: "none",
      }),
    );

    const mockKeycloak: Keycloak = {
      async authorizationUrl(tx) {
        lastTx = tx;
        return new URL(`https://sso.example.com/auth?state=${tx.state}`);
      },
      async exchangeCode() {
        return {
          access_token: "kc-good",
          token_type: "Bearer",
          expires_in: 300,
          refresh_token: "kc-rt-1",
          refresh_expires_in: 0,
          scope: "openid email",
        };
      },
      async refresh() {
        refreshCalls++;
        return {
          access_token: "kc-invalid-after-refresh",
          token_type: "Bearer",
          expires_in: 300,
          refresh_token: "kc-rt-2",
          refresh_expires_in: 0,
          scope: "openid email",
        };
      },
      async verifyAccessToken(token) {
        if (token !== "kc-good") {
          throw new OAuthError(OAuthErrorCode.InvalidToken, "Token rejected");
        }
        return {
          token,
          clientId: "kc-client",
          expiresAt: Math.floor(now() / 1000) + 300,
          scopes: ["openid", "email"],
          extra: { subject: "u-cors", email: "cors@example.com" },
        };
      },
    };

    const ezMcp = await createEzMcp({
      publicUrl: base,
      server: { name: "cors-mcp", version: "2.0.0" },
      setupServer(server) {
        server.registerTool(
          "ping",
          {
            description: "Ping",
            outputSchema: z.object({ ok: z.boolean() }),
          },
          async () => ({
            content: [{ type: "text", text: "ok" }],
            structuredContent: { ok: true },
          }),
        );
      },
      keycloak: mockKeycloak,
      store: kvStore,
      storeKeyPrefix: "cors:",
      oauth: {
        staticClients: [
          {
            client_id: "http-client",
            redirect_uris: ["http://localhost:9999/cb"],
            token_endpoint_auth_method: "none",
          },
          {
            client_id: "ide-client",
            redirect_uris: ["vscode://acme.ext/cb"],
            token_endpoint_auth_method: "none",
          },
        ],
      },
      http: {
        allowedOrigins: ["https://allowed.example.com"],
      },
      now,
    });

    const fetch = requestWith(ezMcp);
    try {
      // 1. CORS preflight on /mcp
      const preflightOk = await fetch(`${base}/mcp`, {
        method: "OPTIONS",
        headers: {
          Origin: "https://allowed.example.com",
          "Access-Control-Request-Method": "POST",
          "Access-Control-Request-Headers": "Authorization, Content-Type, MCP-Protocol-Version",
        },
      });
      assert.equal(preflightOk.status, 204);
      assert.equal(preflightOk.headers.get("access-control-allow-origin"), "https://allowed.example.com");
      assert.match(preflightOk.headers.get("access-control-allow-methods") ?? "", /\bPOST\b/);
      assert.match(preflightOk.headers.get("access-control-allow-headers") ?? "", /\bAuthorization\b/);
      assert.match(preflightOk.headers.get("access-control-allow-headers") ?? "", /\bMCP-Protocol-Version\b/);
      assert.match(preflightOk.headers.get("access-control-expose-headers") ?? "", /\bWWW-Authenticate\b/);
      assert.match(preflightOk.headers.get("vary") ?? "", /\bOrigin\b/);

      const preflightBad = await fetch(`${base}/mcp`, {
        method: "OPTIONS",
        headers: { Origin: "https://evil.example.com" },
      });
      assert.equal(preflightBad.status, 403);
      assert.equal(preflightBad.headers.get("access-control-allow-origin"), null);

      // 2. Unauthenticated POST /mcp with allowed Origin exposes WWW-Authenticate via CORS
      const unauthCors = await fetch(`${base}/mcp`, {
        method: "POST",
        headers: {
          Origin: "https://allowed.example.com",
          "Content-Type": "application/json",
        },
        body: "{}",
      });
      assert.equal(unauthCors.status, 401);
      assert.equal(unauthCors.headers.get("access-control-allow-origin"), "https://allowed.example.com");
      assert.match(unauthCors.headers.get("access-control-expose-headers") ?? "", /\bWWW-Authenticate\b/);
      assert.ok(unauthCors.headers.get("www-authenticate"));

      // 3. Authenticated POST /mcp with allowed Origin keeps CORS + Vary headers
      const authCors = await fetch(`${base}/mcp`, {
        method: "POST",
        headers: {
          Origin: "https://allowed.example.com",
          Authorization: "Bearer kc-good",
          "Content-Type": "application/json",
          Accept: "application/json, text/event-stream",
          "MCP-Protocol-Version": MODERN_PROTOCOL_VERSION,
          "Mcp-Method": "tools/call",
          "Mcp-Name": "ping",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: { name: "ping", arguments: {}, _meta: modernMeta() },
        }),
      });
      assert.equal(authCors.status, 200);
      assert.equal(authCors.headers.get("access-control-allow-origin"), "https://allowed.example.com");
      assert.match(authCors.headers.get("vary") ?? "", /\bOrigin\b/);

      // 4. /authorize validation error preserves state on HTTP redirect
      const { verifier, challenge } = pkcePair();
      const badReqAuth = new URL(`${base}/authorize`);
      badReqAuth.searchParams.set("client_id", "http-client");
      badReqAuth.searchParams.set("redirect_uri", "http://localhost:9999/cb");
      badReqAuth.searchParams.set("response_type", "token");
      badReqAuth.searchParams.set("code_challenge", challenge);
      badReqAuth.searchParams.set("code_challenge_method", "S256");
      badReqAuth.searchParams.set("state", "err-state");
      const badReqRes = await fetch(badReqAuth, { redirect: "manual" });
      assert.equal(badReqRes.status, 302);
      const badReqLoc = new URL(badReqRes.headers.get("location")!);
      assert.equal(badReqLoc.searchParams.get("error"), "invalid_request");
      assert.equal(badReqLoc.searchParams.get("state"), "err-state");

      // 5. /authorize scope error on custom IDE scheme renders continuation HTML (no 302)
      const badIdeAuth = new URL(`${base}/authorize`);
      badIdeAuth.searchParams.set("client_id", "ide-client");
      badIdeAuth.searchParams.set("redirect_uri", "vscode://acme.ext/cb");
      badIdeAuth.searchParams.set("response_type", "code");
      badIdeAuth.searchParams.set("code_challenge", challenge);
      badIdeAuth.searchParams.set("code_challenge_method", "S256");
      badIdeAuth.searchParams.set("scope", "openid bogus");
      badIdeAuth.searchParams.set("state", "ide-err");
      const badIdeRes = await fetch(badIdeAuth, { redirect: "manual" });
      assert.equal(badIdeRes.status, 200);
      assert.match(badIdeRes.headers.get("content-type") ?? "", /text\/html/);
      const badIdeHtml = await badIdeRes.text();
      assert.ok(badIdeHtml.includes("<title>Sign-in failed</title>"));
      assert.ok(!badIdeHtml.includes("http-equiv=\"refresh\""));
      const badIdeHref = decodeHtml(badIdeHtml.match(/<a class="button primary" href="([^"]+)"/)![1]!);
      const badIdeUrl = new URL(badIdeHref);
      assert.equal(badIdeUrl.searchParams.get("error"), "invalid_scope");
      assert.equal(badIdeUrl.searchParams.get("state"), "ide-err");

      // 6. Persisted client with disallowed redirect scheme gets 400 JSON and never redirects
      const badSchemeAuth = new URL(`${base}/authorize`);
      badSchemeAuth.searchParams.set("client_id", "persisted-bad");
      badSchemeAuth.searchParams.set("redirect_uri", "legacyapp://cb");
      badSchemeAuth.searchParams.set("response_type", "code");
      badSchemeAuth.searchParams.set("code_challenge", challenge);
      badSchemeAuth.searchParams.set("code_challenge_method", "S256");
      badSchemeAuth.searchParams.set("state", "bad-scheme");
      const badSchemeRes = await fetch(badSchemeAuth, { redirect: "manual" });
      assert.equal(badSchemeRes.status, 400);
      assert.equal(badSchemeRes.headers.get("location"), null);
      assert.equal(((await badSchemeRes.json()) as { error: string }).error, "invalid_request");

      // 7. Refresh token returning InvalidToken maps to 400 invalid_grant and evicts token
      const authUrl = new URL(`${base}/authorize`);
      authUrl.searchParams.set("client_id", "http-client");
      authUrl.searchParams.set("redirect_uri", "http://localhost:9999/cb");
      authUrl.searchParams.set("response_type", "code");
      authUrl.searchParams.set("code_challenge", challenge);
      authUrl.searchParams.set("code_challenge_method", "S256");
      const authRes = await fetch(authUrl);
      assert.equal(authRes.status, 200);
      const c1 = authRes.headers.getSetCookie()[0]!.split(";")[0]!;
      const consentHtml = await authRes.text();
      const consentId = consentHtml.match(/name="consentId" value="([^"]+)"/)![1]!;
      const csrfToken = consentHtml.match(/name="csrfToken" value="([^"]+)"/)![1]!;

      const consentRes = await fetch(`${base}/consent`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded", Cookie: c1 },
        body: new URLSearchParams({ consentId, csrfToken, decision: "allow" }),
      });
      assert.equal(consentRes.status, 200);
      const c2 = consentRes.headers
        .getSetCookie()
        .find((c) => c.includes("callback-"))!
        .split(";")[0]!;
      const cbRes = await fetch(`${base}/callback?state=${lastTx!.state}&code=kc-code`, {
        headers: { Cookie: c2 },
        redirect: "manual",
      });
      assert.equal(cbRes.status, 302);
      const code = new URL(cbRes.headers.get("location")!).searchParams.get("code")!;

      const tokRes = await fetch(`${base}/token`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          client_id: "http-client",
          code,
          code_verifier: verifier,
          redirect_uri: "http://localhost:9999/cb",
        }),
      });
      assert.equal(tokRes.status, 200);
      const tokJson = (await tokRes.json()) as KeycloakTokens;

      const refreshFail1 = await fetch(`${base}/token`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "refresh_token",
          client_id: "http-client",
          refresh_token: tokJson.refresh_token!,
        }),
      });
      assert.equal(refreshFail1.status, 400);
      assert.equal(((await refreshFail1.json()) as { error: string }).error, "invalid_grant");

      const refreshFail2 = await fetch(`${base}/token`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "refresh_token",
          client_id: "http-client",
          refresh_token: tokJson.refresh_token!,
        }),
      });
      assert.equal(refreshFail2.status, 400);
      assert.equal(refreshCalls, 1);
    } finally {
      await ezMcp.close();
    }
  });

  it("handles confidential clients, omitted redirect_uri, PKCE burn, 415/404 /mcp, and Zod error formatting", async () => {
    const now = () => Date.now();
    let lastTx: UpstreamTransaction | undefined;
    const mockKeycloak: Keycloak = {
      async authorizationUrl(tx) {
        lastTx = tx;
        return new URL(`https://sso.example.com/auth?state=${tx.state}`);
      },
      async exchangeCode() {
        return {
          access_token: "kc-good",
          token_type: "Bearer",
          expires_in: 300,
          scope: "openid email",
        };
      },
      async refresh() {
        throw new Error("unused");
      },
      async verifyAccessToken(token) {
        if (token !== "kc-good") throw new OAuthError(OAuthErrorCode.InvalidToken, "Bad token");
        return {
          token,
          clientId: "kc-client",
          expiresAt: Math.floor(now() / 1000) + 300,
          scopes: ["openid", "email"],
          extra: { subject: "u-conf", email: "conf@example.com" },
        };
      },
    };

    // staticClients requires non-empty client_secret when auth method is client_secret_post
    await assert.rejects(
      () =>
        createEzMcp({
          publicUrl: base,
          server: { name: "bad-static", version: "1.0.0" },
          setupServer() {},
          keycloak: mockKeycloak,
          oauth: {
            staticClients: [
              {
                client_id: "missing-secret",
                redirect_uris: ["http://localhost:9999/cb"],
                token_endpoint_auth_method: "client_secret_post",
              },
            ],
          },
        }),
      /client_secret/,
    );

    const ezMcp = await createEzMcp({
      publicUrl: base,
      server: { name: "conf-mcp", version: "2.0.0" },
      setupServer() {},
      keycloak: mockKeycloak,
      mcp: { handlerOptions: { maxRequestBodySize: 50 } },
      now,
    });

    const fetch = requestWith(ezMcp);
    try {
      // Zod validation error_description is single-line (no newlines)
      const badReg = await fetch(`${base}/register`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({}),
      });
      assert.equal(badReg.status, 400);
      const badRegJson = (await badReg.json()) as { error: string; error_description: string };
      assert.equal(badRegJson.error, "invalid_client_metadata");
      assert.ok(!/[\r\n]/.test(badRegJson.error_description));

      // Non-JSON POST /mcp returns JSON-RPC 415; /mcp/subpath returns 404
      const nonJsonRes = await fetch(`${base}/mcp`, {
        method: "POST",
        headers: {
          Authorization: "Bearer kc-good",
          "Content-Type": "text/plain",
        },
        body: "x".repeat(200),
      });
      assert.equal(nonJsonRes.status, 415);
      const nonJsonBody = (await nonJsonRes.json()) as { jsonrpc: string; error: { code: number } };
      assert.equal(nonJsonBody.jsonrpc, "2.0");
      assert.equal(nonJsonBody.error.code, -32000);

      const subpathRes = await fetch(`${base}/mcp/subpath`, { method: "POST" });
      assert.equal(subpathRes.status, 404);

      // Register confidential client (default client_secret_post)
      const regRes = await fetch(`${base}/register`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          redirect_uris: ["http://localhost:9999/cb"],
        }),
      });
      assert.equal(regRes.status, 201);
      const client = (await regRes.json()) as { client_id: string; client_secret?: string };
      assert.ok(client.client_secret && client.client_secret.length > 0);

      const completeCodeFlow = async () => {
        const { verifier, challenge } = pkcePair();
        // Omit redirect_uri on /authorize (single-URI client)
        const authUrl = new URL(`${base}/authorize`);
        authUrl.searchParams.set("client_id", client.client_id);
        authUrl.searchParams.set("response_type", "code");
        authUrl.searchParams.set("code_challenge", challenge);
        authUrl.searchParams.set("code_challenge_method", "S256");
        const authRes = await fetch(authUrl);
        assert.equal(authRes.status, 200);
        const c1 = authRes.headers.getSetCookie()[0]!.split(";")[0]!;
        const html = await authRes.text();
        const consentId = html.match(/name="consentId" value="([^"]+)"/)![1]!;
        const csrfToken = html.match(/name="csrfToken" value="([^"]+)"/)![1]!;

        const consentRes = await fetch(`${base}/consent`, {
          method: "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded", Cookie: c1 },
          body: new URLSearchParams({ consentId, csrfToken, decision: "allow" }),
        });
        assert.equal(consentRes.status, 200);
        const c2 = consentRes.headers
          .getSetCookie()
          .find((c) => c.includes("callback-"))!
          .split(";")[0]!;
        const cbRes = await fetch(`${base}/callback?state=${lastTx!.state}&code=kc-code`, {
          headers: { Cookie: c2 },
          redirect: "manual",
        });
        assert.equal(cbRes.status, 302);
        const code = new URL(cbRes.headers.get("location")!).searchParams.get("code")!;
        return { verifier, code };
      };

      // 1. Confidential secret enforcement & omitted redirect_uri at /token
      const flow1 = await completeCodeFlow();
      const missingSecretRes = await fetch(`${base}/token`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          client_id: client.client_id,
          code: flow1.code,
          code_verifier: flow1.verifier,
        }),
      });
      assert.equal(missingSecretRes.status, 400);
      assert.equal(((await missingSecretRes.json()) as { error: string }).error, "invalid_client");

      const wrongSecretRes = await fetch(`${base}/token`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          client_id: client.client_id,
          client_secret: "wrong-secret",
          code: flow1.code,
          code_verifier: flow1.verifier,
        }),
      });
      assert.equal(wrongSecretRes.status, 400);
      assert.equal(((await wrongSecretRes.json()) as { error: string }).error, "invalid_client");

      const goodSecretOmittedRedirect = await fetch(`${base}/token`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          client_id: client.client_id,
          client_secret: client.client_secret,
          code: flow1.code,
          code_verifier: flow1.verifier,
        }),
      });
      assert.equal(goodSecretOmittedRedirect.status, 200);

      // 2. Failed PKCE attempt consumes the authorization code
      const flow2 = await completeCodeFlow();
      const badPkceRes = await fetch(`${base}/token`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          client_id: client.client_id,
          client_secret: client.client_secret,
          code: flow2.code,
          code_verifier: "wrong-verifier-value-at-least-43-characters-long",
        }),
      });
      assert.equal(badPkceRes.status, 400);
      assert.equal(((await badPkceRes.json()) as { error: string }).error, "invalid_grant");

      const retryGoodPkceRes = await fetch(`${base}/token`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          client_id: client.client_id,
          client_secret: client.client_secret,
          code: flow2.code,
          code_verifier: flow2.verifier,
        }),
      });
      assert.equal(retryGoodPkceRes.status, 400);
      assert.equal(((await retryGoodPkceRes.json()) as { error: string }).error, "invalid_grant");
    } finally {
      await ezMcp.close();
    }
  });
});
