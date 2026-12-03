import { createHash, randomBytes, randomUUID } from "node:crypto";
import type { Request, Response } from "express";
import type { OAuthServerProvider, AuthorizationParams } from "@modelcontextprotocol/sdk/server/auth/provider.js";
import type { OAuthRegisteredClientsStore } from "@modelcontextprotocol/sdk/server/auth/clients.js";
import type { OAuthClientInformationFull, OAuthTokens } from "@modelcontextprotocol/sdk/shared/auth.js";
import { ResponseBodyError } from "openid-client";
import {
  InvalidClientMetadataError,
  InvalidGrantError,
  InvalidRequestError,
  InvalidScopeError,
  ServerError,
} from "@modelcontextprotocol/sdk/server/auth/errors.js";
import type { Config } from "../config.js";
import { logError } from "../errors.js";
import { browserCookie, cookieOptions, createConsentPages, sameSecret } from "./consent.js";
import { OIDC_SCOPES, parseScopes, type Keycloak, type KeycloakTokens, type UpstreamTransaction } from "./keycloak.js";
import { TtlMap } from "./store.js";

const HANDSHAKE_TTL = 5 * 60_000;
const CODE_TTL = 2 * 60_000;
const IDE_SCHEMES = new Set(["vscode:", "vscode-insiders:", "cursor:", "windsurf:"]);
const secret = () => randomBytes(32).toString("base64url");
const fingerprint = (token: string) => createHash("sha256").update(token).digest("hex");

type Authorization = { clientId: string; params: AuthorizationParams; scopes: string[] };
type Consent = Authorization & { csrfToken: string };
type Callback = Authorization & UpstreamTransaction & { browserSecret: string };
type Code = Authorization & { tokens: KeycloakTokens };
type RefreshOwner = { clientId: string; scopes: string[] };

function validateRedirectUri(value: string): void {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new InvalidClientMetadataError("Invalid redirect URI");
  }
  const loopback = ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
  if (
    url.username || url.password || url.hash ||
    !(url.protocol === "https:" ||
      (url.protocol === "http:" && loopback) ||
      IDE_SCHEMES.has(url.protocol))
  ) {
    throw new InvalidClientMetadataError("Redirect URI must use HTTPS, loopback HTTP, or an explicitly supported IDE scheme");
  }
}

export class KeycloakOAuthProvider implements OAuthServerProvider {
  readonly clientsStore: OAuthRegisteredClientsStore;
  private readonly consents: TtlMap<Consent>;
  private readonly callbacks: TtlMap<Callback>;
  private readonly codes: TtlMap<Code>;
  private readonly refreshOwners: TtlMap<RefreshOwner>;
  private readonly secureCookies: boolean;
  private readonly cookiePrefix: string;

  constructor(
    private readonly config: Config,
    private readonly keycloak: Keycloak,
    private readonly now: () => number = Date.now,
    private readonly pages = createConsentPages(config),
  ) {
    this.consents = new TtlMap(now);
    this.callbacks = new TtlMap(now);
    this.codes = new TtlMap(now);
    this.refreshOwners = new TtlMap(now);
    this.secureCookies = config.publicUrl.protocol === "https:";
    this.cookiePrefix = this.secureCookies ? "__Host-ezmcp-" : "ezmcp-dev-";
    const clients = new Map<string, OAuthClientInformationFull>();
    this.clientsStore = {
      getClient: (clientId) => clients.get(clientId),
      registerClient: (metadata) => {
        if (!metadata.redirect_uris.length) {
          throw new InvalidClientMetadataError("At least one redirect URI is required");
        }
        metadata.redirect_uris.forEach(validateRedirectUri);
        if (!["none", "client_secret_post"].includes(metadata.token_endpoint_auth_method ?? "client_secret_post")) {
          throw new InvalidClientMetadataError("Supported authentication methods: none, client_secret_post");
        }
        const client = {
          ...metadata,
          token_endpoint_auth_method: metadata.token_endpoint_auth_method ?? "client_secret_post",
          client_id: randomUUID(),
          client_id_issued_at: Math.floor(now() / 1000),
        };
        clients.set(client.client_id, client);
        return client;
      },
    };
  }

  private validateResource(resource?: URL): void {
    if (resource && resource.href !== this.config.resourceUrl.href) {
      throw new InvalidRequestError("Unknown resource");
    }
  }

  async authorize(client: OAuthClientInformationFull, params: AuthorizationParams, res: Response): Promise<void> {
    this.validateResource(params.resource);
    const requestedScopes = parseScopes(params.scopes);
    if (requestedScopes.some((scope) => !OIDC_SCOPES.includes(scope))) {
      throw new InvalidScopeError("Only openid, profile, and email are supported");
    }
    if (requestedScopes.length > 0 && !requestedScopes.includes("openid")) {
      throw new InvalidScopeError("The openid scope is required");
    }
    const scopes = requestedScopes.length > 0 ? requestedScopes : [...OIDC_SCOPES];
    const consentId = secret();
    const csrfToken = secret();
    this.consents.set(consentId, { clientId: client.client_id, params, scopes, csrfToken }, HANDSHAKE_TTL);
    res.cookie(`${this.cookiePrefix}consent-${consentId}`, csrfToken, cookieOptions(this.secureCookies, HANDSHAKE_TTL));
    this.pages.consent(res, consentId, csrfToken, client.client_name ?? "Unnamed MCP client", params.redirectUri);
  }

  async consent(req: Request, res: Response): Promise<void> {
    const { consentId, csrfToken, decision } = req.body ?? {};
    const pending = typeof consentId === "string" ? this.consents.get(consentId) : undefined;
    const cookieName = `${this.cookiePrefix}consent-${consentId}`;
    if (
      !pending || typeof csrfToken !== "string" ||
      !sameSecret(csrfToken, pending.csrfToken) ||
      !sameSecret(browserCookie(req, cookieName), pending.csrfToken)
    ) {
      res.status(403).send("Invalid or expired consent");
      return;
    }
    if (decision !== "allow" && decision !== "deny") {
      res.status(400).send("Expected allow or deny");
      return;
    }
    this.consents.take(consentId);
    res.clearCookie(cookieName, cookieOptions(this.secureCookies, 0));
    if (decision === "deny") {
      this.pages.continuation(res, this.clientRedirect(pending.params, { error: "access_denied" }), decision);
      return;
    }

    const transaction: Callback = {
      clientId: pending.clientId,
      params: pending.params,
      scopes: pending.scopes,
      state: secret(),
      codeVerifier: secret(),
      nonce: secret(),
      browserSecret: secret(),
    };
    const url = await this.keycloak.authorizationUrl(transaction);
    this.callbacks.set(transaction.state, transaction, HANDSHAKE_TTL);
    res.cookie(
      `${this.cookiePrefix}callback-${transaction.state}`,
      transaction.browserSecret,
      cookieOptions(this.secureCookies, HANDSHAKE_TTL),
    );
    this.pages.continuation(res, url, decision);
  }

  async callback(req: Request, res: Response): Promise<void> {
    const state = req.query.state;
    const pending = typeof state === "string" ? this.callbacks.get(state) : undefined;
    const cookieName = `${this.cookiePrefix}callback-${state}`;
    if (!pending || !sameSecret(browserCookie(req, cookieName), pending.browserSecret)) {
      res.status(400).send("Invalid or expired callback");
      return;
    }
    this.callbacks.take(pending.state);
    res.clearCookie(cookieName, cookieOptions(this.secureCookies, 0));
    try {
      const callbackUrl = new URL(this.config.callbackUrl);
      callbackUrl.search = new URL(req.originalUrl, this.config.publicUrl).search;
      const tokens = await this.keycloak.exchangeCode(callbackUrl, pending);
      await this.keycloak.verifyAccessToken(tokens.access_token);
      const code = secret();
      this.codes.set(code, { clientId: pending.clientId, params: pending.params, scopes: pending.scopes, tokens }, CODE_TTL);
      res.redirect(302, this.clientRedirect(pending.params, { code }).href);
    } catch (error) {
      logError("Keycloak callback failed", error);
      res.redirect(302, this.clientRedirect(pending.params, {
        error: "access_denied",
        error_description: "Keycloak login failed or the access token did not contain a verified user",
      }).href);
    }
  }

  private clientRedirect(params: AuthorizationParams, values: Record<string, string>): URL {
    const redirect = new URL(params.redirectUri);
    for (const [name, value] of Object.entries(values)) redirect.searchParams.set(name, value);
    if (params.state !== undefined) redirect.searchParams.set("state", params.state);
    return redirect;
  }

  async challengeForAuthorizationCode(client: OAuthClientInformationFull, code: string): Promise<string> {
    const pending = this.codes.get(code);
    if (!pending || pending.clientId !== client.client_id) throw new InvalidGrantError("Invalid authorization code");
    return pending.params.codeChallenge;
  }

  async exchangeAuthorizationCode(
    client: OAuthClientInformationFull,
    code: string,
    _codeVerifier?: string,
    redirectUri?: string,
    resource?: URL,
  ): Promise<OAuthTokens> {
    this.validateResource(resource);
    const pending = this.codes.get(code);
    if (
      !pending || pending.clientId !== client.client_id ||
      redirectUri !== pending.params.redirectUri
    ) {
      throw new InvalidGrantError("Invalid authorization code or redirect URI");
    }
    // The SDK has already checked inbound PKCE before calling this method.
    if (!this.codes.take(code)) throw new InvalidGrantError("Invalid authorization code");
    let expiresAt: number | undefined;
    try {
      expiresAt = (await this.keycloak.verifyAccessToken(pending.tokens.access_token)).expiresAt;
    } catch (error) {
      logError("Keycloak access token verification failed during code exchange", error);
      if (error instanceof ServerError) throw error;
      throw new InvalidGrantError("Keycloak access token is no longer valid");
    }
    const expiresIn = expiresAt === undefined ? 0 : Math.floor(expiresAt - this.now() / 1000);
    if (expiresIn <= 0) throw new InvalidGrantError("Keycloak access token has expired");
    this.rememberRefreshToken(client.client_id, pending.tokens, pending.scopes);
    return { ...pending.tokens, expires_in: expiresIn };
  }

  async exchangeRefreshToken(
    client: OAuthClientInformationFull,
    refreshToken: string,
    scopes?: string[],
    resource?: URL,
  ): Promise<OAuthTokens> {
    this.validateResource(resource);
    const key = fingerprint(refreshToken);
    const owner = this.refreshOwners.get(key);
    if (!owner || owner.clientId !== client.client_id) throw new InvalidGrantError("Invalid refresh token");
    const requestedScopes = parseScopes(scopes);
    if (requestedScopes.some((scope) => !owner.scopes.includes(scope))) {
      throw new InvalidScopeError("Refresh cannot expand the original scopes");
    }
    let tokens: KeycloakTokens;
    try {
      tokens = await this.keycloak.refresh(
        refreshToken,
        requestedScopes.length > 0 ? requestedScopes : undefined,
      );
      await this.keycloak.verifyAccessToken(tokens.access_token);
    } catch (error) {
      if (error instanceof ResponseBodyError && error.error === "invalid_grant") {
        throw new InvalidGrantError("Keycloak rejected the refresh token");
      }
      logError("Keycloak refresh or access token verification failed", error);
      throw new ServerError("Could not refresh the Keycloak token");
    }
    const allowedScopes = requestedScopes.length > 0 ? requestedScopes : owner.scopes;
    if (tokens.refresh_token) this.refreshOwners.delete(key);
    this.rememberRefreshToken(client.client_id, tokens, allowedScopes);
    return tokens;
  }

  private rememberRefreshToken(
    clientId: string,
    tokens: KeycloakTokens,
    allowedScopes: string[] = OIDC_SCOPES,
  ): void {
    if (!tokens.refresh_token) return;
    const ttlMs =
      tokens.refresh_expires_in === undefined || tokens.refresh_expires_in === 0
        ? Infinity
        : tokens.refresh_expires_in * 1000;
    if (ttlMs <= 0) return;
    const grantedScopes = parseScopes(tokens.scope);
    const scopes = grantedScopes.length > 0
      ? grantedScopes.filter((scope) => allowedScopes.includes(scope))
      : [...allowedScopes];
    this.refreshOwners.set(fingerprint(tokens.refresh_token), { clientId, scopes }, ttlMs);
  }

  async verifyAccessToken(token: string) {
    try {
      return await this.keycloak.verifyAccessToken(token);
    } catch (error) {
      if (error instanceof ServerError) {
        logError("Keycloak access token verification failed", error);
      }
      throw error;
    }
  }
}
