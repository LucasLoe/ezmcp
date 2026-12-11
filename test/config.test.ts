import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { loadEnvConfig, normalizeConfig, parseScopes } from "../src/config.js";

const baseOptions = () => ({
  publicUrl: "https://mcp.example.com",
  server: { name: "test-mcp", version: "1.0.0" },
  setupServer() {},
  keycloak: {
    issuer: "https://sso.example.com/realms/demo",
    clientId: "cid",
    clientSecret: "csec",
  },
});

describe("parseScopes", () => {
  it("normalizes strings and string arrays", () => {
    assert.deepEqual(parseScopes(undefined), []);
    assert.deepEqual(parseScopes(""), []);
    assert.deepEqual(parseScopes("   "), []);
    assert.deepEqual(parseScopes([""]), []);
    assert.deepEqual(parseScopes(["openid", "", "email openid"]), ["openid", "email"]);
    assert.deepEqual(parseScopes("openid   profile\temail openid"), ["openid", "profile", "email"]);
  });
});

describe("normalizeConfig", () => {
  it("normalizes defaults and custom options", () => {
    const cfg = normalizeConfig({
      ...baseOptions(),
      mcpPath: "/custom-mcp/",
      oauth: {
        scopes: ["openid", "email", "portal:read"],
        defaultScopes: ["openid", "portal:read"],
        allowedRedirectSchemes: ["MyApp", "vscode:"],
        clientTtlMs: null,
      },
      http: {
        allowedOrigins: ["https://ui.example.com/some/path"],
      },
    });

    assert.equal(cfg.mcpPath, "/custom-mcp");
    assert.equal(cfg.resourceUrl.href, "https://mcp.example.com/custom-mcp");
    assert.equal(cfg.callbackUrl.href, "https://mcp.example.com/callback");
    assert.deepEqual(cfg.oauth.scopes, ["openid", "email", "portal:read"]);
    assert.deepEqual(cfg.oauth.defaultScopes, ["openid", "portal:read"]);
    assert.deepEqual([...cfg.oauth.allowedRedirectSchemes], ["myapp:", "vscode:"]);
    assert.equal(cfg.oauth.clientTtlMs, null);
    assert.ok(cfg.allowedOrigins.has("https://mcp.example.com"));
    assert.ok(cfg.allowedOrigins.has("https://ui.example.com"));
  });

  it("rejects invalid publicUrl, mcpPath, scopes, and redirect schemes", () => {
    assert.throws(
      () => normalizeConfig({ ...baseOptions(), publicUrl: "http://mcp.example.com" }),
      /HTTPS/,
    );
    assert.throws(
      () => normalizeConfig({ ...baseOptions(), publicUrl: "http://[::1]:3000" }),
      /HTTPS/,
    );
    assert.throws(
      () => normalizeConfig({ ...baseOptions(), publicUrl: "https://mcp.example.com/subpath" }),
      /origin/,
    );
    assert.throws(
      () => normalizeConfig({ ...baseOptions(), mcpPath: "/" }),
      /cannot be "\/"/,
    );
    assert.throws(
      () =>
        normalizeConfig({
          ...baseOptions(),
          oauth: { scopes: ["openid", "email"], defaultScopes: ["openid", "profile"] },
        }),
      /subset/,
    );
    assert.throws(
      () =>
        normalizeConfig({
          ...baseOptions(),
          oauth: { scopes: ["email"] },
        }),
      /openid/,
    );
    assert.throws(
      () =>
        normalizeConfig({
          ...baseOptions(),
          oauth: { scopes: ["openid", "email"], defaultScopes: ["email"] },
        }),
      /openid/,
    );
    assert.throws(
      () =>
        normalizeConfig({
          ...baseOptions(),
          oauth: { allowedRedirectSchemes: ["javascript:"] },
        }),
      /forbidden/,
    );
    assert.throws(
      () =>
        normalizeConfig({
          ...baseOptions(),
          http: { allowedOrigins: ["vscode-webview://abc"] },
        }),
      /Invalid allowed origin/,
    );
    assert.throws(
      () =>
        normalizeConfig({
          ...baseOptions(),
          http: { allowedOrigins: ["file:///tmp"] },
        }),
      /Invalid allowed origin/,
    );
    assert.throws(
      () => normalizeConfig({ ...baseOptions(), mcpPath: "/authorize" }),
      /reserved/,
    );
    assert.throws(
      () => normalizeConfig({ ...baseOptions(), mcpPath: "/.well-known/foo" }),
      /reserved/,
    );
    assert.throws(
      () => normalizeConfig({ ...baseOptions(), mcpPath: "//example.com/mcp" }),
      /absolute path/,
    );
  });
});

describe("loadEnvConfig", () => {
  it("parses scopes, audience, and mcpPath", () => {
    const env = loadEnvConfig({
      MCP_PUBLIC_URL: "https://mcp.example.com",
      MCP_PATH: "/api/mcp",
      MCP_APP_NAME: "Portal MCP",
      MCP_UI_DIR: "./branding",
      KEYCLOAK_ISSUER: "https://sso.example.com/realms/prod",
      KEYCLOAK_CLIENT_ID: "portal-mcp",
      KEYCLOAK_CLIENT_SECRET: "secret-value",
      KEYCLOAK_SCOPES: "openid email portal:read",
      KEYCLOAK_AUDIENCE: "portal-api, billing-api",
    });

    assert.equal(env.publicUrl.href, "https://mcp.example.com/");
    assert.equal(env.mcpPath, "/api/mcp");
    assert.equal(env.appName, "Portal MCP");
    assert.deepEqual(env.ui, { directory: "./branding" });
    assert.deepEqual(env.oauth, { scopes: ["openid", "email", "portal:read"] });
    assert.deepEqual(env.keycloak.audience, ["portal-api", "billing-api"]);
  });

  it("parses a single KEYCLOAK_AUDIENCE", () => {
    const env = loadEnvConfig({
      KEYCLOAK_ISSUER: "https://sso.example.com/realms/prod",
      KEYCLOAK_CLIENT_ID: "cid",
      KEYCLOAK_CLIENT_SECRET: "csec",
      KEYCLOAK_AUDIENCE: "single-aud",
    });

    assert.equal(env.keycloak.audience, "single-aud");
    assert.equal(env.oauth, undefined);
  });
});
