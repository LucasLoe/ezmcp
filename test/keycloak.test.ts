import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import https from "node:https";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, describe, it } from "node:test";
import { exportJWK, generateKeyPair, SignJWT, errors as joseErrors } from "jose";
import { OAuthError, OAuthErrorCode } from "@modelcontextprotocol/server";
import { connectKeycloak } from "../src/auth/keycloak.js";

describe("connectKeycloak", () => {
  let tmpDir: string;
  let kcServer: https.Server;
  let issuerHref: string;
  let privateKey: Awaited<ReturnType<typeof generateKeyPair>>["privateKey"];
  let publicJwk: Awaited<ReturnType<typeof exportJWK>>;
  let jwksStatus = 200;
  let lastTokenAuthHeader: string | undefined;
  let lastTokenBody = "";
  let prevTlsEnv: string | undefined;

  before(async () => {
    prevTlsEnv = process.env.NODE_TLS_REJECT_UNAUTHORIZED;
    process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";

    tmpDir = mkdtempSync(join(tmpdir(), "ezmcp-kc-"));
    const keyPath = join(tmpDir, "key.pem");
    const certPath = join(tmpDir, "cert.pem");
    execFileSync(
      "openssl",
      [
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-keyout",
        keyPath,
        "-out",
        certPath,
        "-days",
        "1",
        "-nodes",
        "-subj",
        "/CN=localhost",
      ],
      { stdio: "ignore" },
    );
    const tlsOpts = { key: readFileSync(keyPath), cert: readFileSync(certPath) };

    const kp = await generateKeyPair("RS256");
    privateKey = kp.privateKey;
    publicJwk = await exportJWK(kp.publicKey);
    publicJwk.kid = "kid-1";
    publicJwk.use = "sig";
    publicJwk.alg = "RS256";

    kcServer = https.createServer(tlsOpts, (req, res) => {
      const url = new URL(req.url ?? "/", "https://localhost");
      if (url.pathname === "/realms/test/.well-known/openid-configuration") {
        const addr = kcServer.address();
        assert.ok(addr && typeof addr === "object");
        const origin = `https://localhost:${addr.port}`;
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            issuer: `${origin}/realms/test`,
            authorization_endpoint: `${origin}/realms/test/protocol/openid-connect/auth`,
            token_endpoint: `${origin}/realms/test/protocol/openid-connect/token`,
            jwks_uri: `${origin}/realms/test/protocol/openid-connect/certs`,
            response_types_supported: ["code"],
            subject_types_supported: ["public"],
            id_token_signing_alg_values_supported: ["RS256"],
          }),
        );
        return;
      }
      if (url.pathname === "/realms/test/protocol/openid-connect/certs") {
        if (jwksStatus !== 200) {
          res.writeHead(jwksStatus);
          res.end("jwks unavailable");
          return;
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ keys: [publicJwk] }));
        return;
      }
      if (url.pathname === "/realms/test/protocol/openid-connect/token") {
        lastTokenAuthHeader = req.headers.authorization;
        let body = "";
        req.on("data", (chunk) => {
          body += chunk;
        });
        req.on("end", () => {
          lastTokenBody = body;
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              access_token: "dummy",
              token_type: "Bearer",
              expires_in: 300,
              refresh_token: "rt-new",
              refresh_expires_in: 0,
              scope: "openid email",
            }),
          );
        });
        return;
      }
      res.writeHead(404);
      res.end();
    });

    await new Promise<void>((resolve) => kcServer.listen(0, "127.0.0.1", resolve));
    const addr = kcServer.address();
    assert.ok(addr && typeof addr === "object");
    issuerHref = `https://localhost:${addr.port}/realms/test`;
  });

  after(async () => {
    if (prevTlsEnv === undefined) {
      delete process.env.NODE_TLS_REJECT_UNAUTHORIZED;
    } else {
      process.env.NODE_TLS_REJECT_UNAUTHORIZED = prevTlsEnv;
    }
    await new Promise<void>((resolve) => kcServer.close(() => resolve()));
    rmSync(tmpDir, { recursive: true, force: true });
  });

  it("supports ClientSecretBasic, ClientSecretPost, scope normalization, and omits empty refresh scope", async () => {
    jwksStatus = 200;
    const kcBasic = await connectKeycloak(
      {
        issuer: issuerHref,
        clientId: "cid-1",
        clientSecret: "csec-1",
        clientAuthMethod: "client_secret_basic",
      },
      "http://localhost:3000/callback",
    );

    const authUrl = await kcBasic.authorizationUrl({
      state: "s1",
      codeVerifier: "v".repeat(43),
      nonce: "n1",
      scopes: ["openid", "portal:read"],
    });
    assert.equal(authUrl.searchParams.get("scope"), "openid portal:read");

    const refreshedBasic = await kcBasic.refresh("rt-1", [""]);
    assert.ok(lastTokenAuthHeader?.startsWith("Basic "));
    assert.ok(!new URLSearchParams(lastTokenBody).has("scope"));
    assert.equal(refreshedBasic.refresh_expires_in, 0);

    const kcPost = await connectKeycloak(
      {
        issuer: issuerHref,
        clientId: "cid-1",
        clientSecret: "csec-1",
        clientAuthMethod: "client_secret_post",
      },
      "http://localhost:3000/callback",
    );
    await kcPost.refresh("rt-1", ["openid"]);
    assert.equal(lastTokenAuthHeader, undefined);
    const params = new URLSearchParams(lastTokenBody);
    assert.equal(params.get("client_id"), "cid-1");
    assert.equal(params.get("client_secret"), "csec-1");
    assert.equal(params.get("scope"), "openid");
  });

  it("validates audience, expectedAzp, requireVerifiedEmail, and extractIdentity", async () => {
    jwksStatus = 200;
    const kcCustom = await connectKeycloak(
      {
        issuer: issuerHref,
        clientId: "cid-1",
        clientSecret: "csec-1",
        audience: "portal-api",
        expectedAzp: false,
        requireVerifiedEmail: false,
        extractIdentity(payload) {
          if (payload.tenant === "forbidden") {
            throw new OAuthError(OAuthErrorCode.InsufficientScope, "need admin");
          }
          if (payload.tenant !== "acme") {
            throw new Error("missing tenant");
          }
          return { subject: payload.sub, tenant: payload.tenant };
        },
      },
      "http://localhost:3000/callback",
    );

    const validToken = await new SignJWT({
      typ: "Bearer",
      tenant: "acme",
      scope: "openid  portal:read",
    })
      .setProtectedHeader({ alg: "RS256", kid: "kid-1" })
      .setIssuer(issuerHref)
      .setAudience("portal-api")
      .setSubject("user-42")
      .setExpirationTime("5m")
      .sign(privateKey);

    const authInfo = await kcCustom.verifyAccessToken(validToken);
    assert.deepEqual(authInfo.extra, { subject: "user-42", tenant: "acme" });
    assert.deepEqual(authInfo.scopes, ["openid", "portal:read"]);

    const wrongAudToken = await new SignJWT({
      typ: "Bearer",
      tenant: "acme",
    })
      .setProtectedHeader({ alg: "RS256", kid: "kid-1" })
      .setIssuer(issuerHref)
      .setAudience("other-api")
      .setSubject("user-42")
      .setExpirationTime("5m")
      .sign(privateKey);

    await assert.rejects(
      () => kcCustom.verifyAccessToken(wrongAudToken),
      (err: unknown) => OAuthError.isInstance(err) && err.code === OAuthErrorCode.InvalidToken,
    );

    const wrongTenantToken = await new SignJWT({
      typ: "Bearer",
      tenant: "other",
    })
      .setProtectedHeader({ alg: "RS256", kid: "kid-1" })
      .setIssuer(issuerHref)
      .setAudience("portal-api")
      .setSubject("user-42")
      .setExpirationTime("5m")
      .sign(privateKey);

    await assert.rejects(
      () => kcCustom.verifyAccessToken(wrongTenantToken),
      (err: unknown) => OAuthError.isInstance(err) && err.code === OAuthErrorCode.InvalidToken,
    );

    const scopeRejectedToken = await new SignJWT({
      typ: "Bearer",
      tenant: "forbidden",
    })
      .setProtectedHeader({ alg: "RS256", kid: "kid-1" })
      .setIssuer(issuerHref)
      .setAudience("portal-api")
      .setSubject("user-42")
      .setExpirationTime("5m")
      .sign(privateKey);

    await assert.rejects(
      () => kcCustom.verifyAccessToken(scopeRejectedToken),
      (err: unknown) => OAuthError.isInstance(err) && err.code === OAuthErrorCode.InsufficientScope,
    );
  });

  it("maps JWKS HTTP errors to ServerError and expired/claim failures to InvalidTokenError", async () => {
    jwksStatus = 500;
    const kcDown = await connectKeycloak(
      {
        issuer: issuerHref,
        clientId: "cid-1",
        clientSecret: "csec-1",
      },
      "http://localhost:3000/callback",
    );

    const goodClaimsToken = await new SignJWT({
      azp: "cid-1",
      typ: "Bearer",
      email: "a@b.com",
      email_verified: true,
    })
      .setProtectedHeader({ alg: "RS256", kid: "kid-1" })
      .setIssuer(issuerHref)
      .setSubject("user-1")
      .setExpirationTime("5m")
      .sign(privateKey);

    await assert.rejects(
      () => kcDown.verifyAccessToken(goodClaimsToken),
      (err: unknown) =>
        OAuthError.isInstance(err) &&
        err.code === OAuthErrorCode.ServerError &&
        err.cause instanceof joseErrors.JOSEError &&
        err.cause.code === "ERR_JOSE_GENERIC",
    );

    jwksStatus = 200;
    const kc = await connectKeycloak(
      {
        issuer: issuerHref,
        clientId: "cid-1",
        clientSecret: "csec-1",
      },
      "http://localhost:3000/callback",
    );

    const expiredToken = await new SignJWT({
      azp: "cid-1",
      typ: "Bearer",
      email: "a@b.com",
      email_verified: true,
    })
      .setProtectedHeader({ alg: "RS256", kid: "kid-1" })
      .setIssuer(issuerHref)
      .setSubject("user-1")
      .setExpirationTime(Math.floor(Date.now() / 1000) - 60)
      .sign(privateKey);

    await assert.rejects(
      () => kc.verifyAccessToken(expiredToken),
      (err: unknown) => OAuthError.isInstance(err) && err.code === OAuthErrorCode.InvalidToken,
    );

    const wrongAzpToken = await new SignJWT({
      azp: "other-client",
      typ: "Bearer",
      email: "a@b.com",
      email_verified: true,
    })
      .setProtectedHeader({ alg: "RS256", kid: "kid-1" })
      .setIssuer(issuerHref)
      .setSubject("user-1")
      .setExpirationTime("5m")
      .sign(privateKey);

    await assert.rejects(
      () => kc.verifyAccessToken(wrongAzpToken),
      (err: unknown) => OAuthError.isInstance(err) && err.code === OAuthErrorCode.InvalidToken,
    );
  });
});
