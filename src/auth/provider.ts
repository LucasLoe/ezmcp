import { createHash, randomBytes, randomUUID } from "node:crypto";
import { stringifySetCookie } from "cookie";
import { AuthorizationResponseError, ResponseBodyError } from "openid-client";
import {
  OAuthError,
  OAuthErrorCode,
  type AuthInfo,
  type OAuthClientInformationFull,
  type OAuthTokenVerifier,
  type OAuthTokens,
} from "@modelcontextprotocol/server";
import { isLoopbackHostname, parseScopes, type NormalizedConfig } from "../config.js";
import { KvNamespace, MemoryKvStore, type EzMcpKvStore } from "../store.js";
import { browserCookie, createConsentPages, sameSecret } from "./consent.js";
import type { Keycloak, KeycloakTokens, UpstreamTransaction } from "./keycloak.js";

const secret = () => randomBytes(32).toString("base64url");
const fingerprint = (token: string) => createHash("sha256").update(token).digest("hex");
const PKCE_VERIFIER_RE = /^[A-Za-z0-9\-._~]{43,128}$/;

/**
 * Verifies an RFC 7636 `S256` PKCE `code_verifier` against a stored `code_challenge`.
 */
export function verifyS256Pkce(codeVerifier: string, codeChallenge: string): boolean {
  if (!PKCE_VERIFIER_RE.test(codeVerifier)) {
    return false;
  }
  const computed = createHash("sha256").update(codeVerifier).digest("base64url");
  return sameSecret(computed, codeChallenge);
}

export interface AuthorizationParams {
  state?: string;
  scopes?: string[];
  codeChallenge: string;
  redirectUri: string;
  redirectUriExplicit?: boolean;
  resource?: URL;
}

type StoredAuthorizationParams = Omit<AuthorizationParams, "resource"> & { resource?: string };
type Authorization = { clientId: string; params: StoredAuthorizationParams; scopes: string[] };
type Consent = Authorization & { csrfToken: string };
type Callback = Authorization & UpstreamTransaction & { browserSecret: string };
type Code = Authorization & { tokens: KeycloakTokens };
type RefreshOwner = { clientId: string; scopes: string[] };

function serializeParams(params: AuthorizationParams): StoredAuthorizationParams {
  return {
    ...params,
    resource: params.resource?.href,
  };
}

export function validateRedirectUri(
  value: string,
  allowedSchemes: ReadonlySet<string>,
  errorCode: OAuthErrorCode = OAuthErrorCode.InvalidClientMetadata,
): void {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new OAuthError(errorCode, "Invalid redirect URI");
  }
  const loopback = isLoopbackHostname(url.hostname);
  if (
    url.username ||
    url.password ||
    url.hash ||
    !(
      url.protocol === "https:" ||
      (url.protocol === "http:" && loopback) ||
      allowedSchemes.has(url.protocol)
    )
  ) {
    throw new OAuthError(
      errorCode,
      "Redirect URI must use HTTPS, loopback HTTP, or an explicitly supported custom scheme",
    );
  }
}

export class KeycloakOAuthProvider implements OAuthTokenVerifier {
  private readonly kv: KvNamespace;
  private readonly staticClients: Map<string, OAuthClientInformationFull>;
  private readonly secureCookies: boolean;
  private readonly cookiePrefix: string;

  constructor(
    private readonly config: NormalizedConfig,
    private readonly keycloak: Keycloak,
    store: EzMcpKvStore = new MemoryKvStore({ now: config.now }),
    private readonly pages = createConsentPages({
      appName: config.appName,
      uiDirectory: config.ui.directory,
      permissionsSummary: config.ui.permissionsSummary,
    }),
  ) {
    this.kv = new KvNamespace(store, config.storeKeyPrefix);
    this.secureCookies = config.publicUrl.protocol === "https:";
    this.cookiePrefix = this.secureCookies ? "__Host-ezmcp-" : "ezmcp-dev-";

    this.staticClients = new Map<string, OAuthClientInformationFull>();
    for (const client of config.oauth.staticClients) {
      if (!client.client_id) {
        throw new Error("staticClients entries must include a non-empty client_id");
      }
      if (!client.redirect_uris.length) {
        throw new Error(`staticClients[${client.client_id}] must include at least one redirect_uri`);
      }
      const authMethod = client.token_endpoint_auth_method ?? "client_secret_post";
      if (authMethod !== "none" && authMethod !== "client_secret_post") {
        throw new Error(
          `staticClients[${client.client_id}] has unsupported token_endpoint_auth_method: ${authMethod}`,
        );
      }
      if (authMethod !== "none" && (!client.client_secret || client.client_secret.length === 0)) {
        throw new Error(
          `staticClients[${client.client_id}] must include a non-empty client_secret when token_endpoint_auth_method is ${authMethod}`,
        );
      }
      for (const uri of client.redirect_uris) {
        validateRedirectUri(uri, config.oauth.allowedRedirectSchemes);
      }
      this.staticClients.set(client.client_id, client);
    }
  }

  async getClient(clientId: string): Promise<OAuthClientInformationFull | undefined> {
    return (
      this.staticClients.get(clientId) ??
      this.kv.getJson<OAuthClientInformationFull>("client", clientId)
    );
  }

  async registerClient(
    metadata: Omit<OAuthClientInformationFull, "client_id" | "client_id_issued_at">,
  ): Promise<OAuthClientInformationFull> {
    if (!this.config.oauth.allowDynamicClientRegistration) {
      throw new OAuthError(OAuthErrorCode.InvalidRequest, "Dynamic client registration is disabled");
    }
    if (!metadata.redirect_uris.length) {
      throw new OAuthError(OAuthErrorCode.InvalidClientMetadata, "At least one redirect URI is required");
    }
    if (
      metadata.client_name !== undefined &&
      metadata.client_name.length > this.config.oauth.maxClientNameLength
    ) {
      throw new OAuthError(
        OAuthErrorCode.InvalidClientMetadata,
        `client_name must not exceed ${this.config.oauth.maxClientNameLength} characters`,
      );
    }
    for (const uri of metadata.redirect_uris) {
      validateRedirectUri(uri, this.config.oauth.allowedRedirectSchemes);
    }
    const authMethod = metadata.token_endpoint_auth_method ?? "client_secret_post";
    if (!["none", "client_secret_post"].includes(authMethod)) {
      throw new OAuthError(
        OAuthErrorCode.InvalidClientMetadata,
        "Supported authentication methods: none, client_secret_post",
      );
    }
    const issuedAt = Math.floor(this.config.now() / 1000);
    const isPublic = authMethod === "none";
    const clientSecret = isPublic ? undefined : randomBytes(32).toString("hex");
    const clientSecretExpiresAt = isPublic
      ? undefined
      : this.config.oauth.clientTtlMs !== null
        ? issuedAt + Math.floor(this.config.oauth.clientTtlMs / 1000)
        : 0;
    const client: OAuthClientInformationFull = {
      ...metadata,
      token_endpoint_auth_method: authMethod,
      client_id: randomUUID(),
      client_id_issued_at: issuedAt,
      client_secret: clientSecret,
      client_secret_expires_at: clientSecretExpiresAt,
    };
    await this.kv.setJson("client", client.client_id, client, this.config.oauth.clientTtlMs ?? undefined);
    return client;
  }

  private validateResource(resource?: URL): void {
    if (
      resource &&
      resource.href.replace(/\/$/, "") !== this.config.resourceUrl.href.replace(/\/$/, "")
    ) {
      throw new OAuthError(OAuthErrorCode.InvalidRequest, "Unknown resource");
    }
  }

  async authorize(client: OAuthClientInformationFull, params: AuthorizationParams): Promise<Response> {
    this.validateResource(params.resource);
    validateRedirectUri(
      params.redirectUri,
      this.config.oauth.allowedRedirectSchemes,
      OAuthErrorCode.InvalidRequest,
    );
    const requestedScopes = parseScopes(params.scopes);
    if (requestedScopes.some((scope) => !this.config.oauth.scopes.includes(scope))) {
      throw new OAuthError(
        OAuthErrorCode.InvalidScope,
        `Supported scopes: ${this.config.oauth.scopes.join(", ")}`,
      );
    }
    if (requestedScopes.length > 0 && !requestedScopes.includes("openid")) {
      throw new OAuthError(OAuthErrorCode.InvalidScope, "The openid scope is required");
    }
    const scopes =
      requestedScopes.length > 0 ? requestedScopes : [...this.config.oauth.defaultScopes];
    const consentId = secret();
    const csrfToken = secret();
    await this.kv.setJson<Consent>(
      "consent",
      consentId,
      {
        clientId: client.client_id,
        params: serializeParams(params),
        scopes,
        csrfToken,
      },
      this.config.oauth.handshakeTtlMs,
    );
    const clientName = client.client_name?.trim() || "Unnamed MCP client";
    const response = this.pages.consent(consentId, csrfToken, clientName, params.redirectUri);
    response.headers.append("Set-Cookie", this.handshakeCookie(`${this.cookiePrefix}consent-${consentId}`, csrfToken));
    return response;
  }

  async consent(req: Request, form: Record<string, string | null>): Promise<Response> {
    const { consentId, csrfToken, decision } = form;
    if (typeof consentId !== "string" || typeof csrfToken !== "string") {
      return new Response("Invalid or expired consent", { status: 403 });
    }
    const pending = await this.kv.getJson<Consent>("consent", consentId);
    const cookieName = `${this.cookiePrefix}consent-${consentId}`;
    if (
      !pending ||
      !sameSecret(csrfToken, pending.csrfToken) ||
      !sameSecret(browserCookie(req, cookieName), pending.csrfToken)
    ) {
      return new Response("Invalid or expired consent", { status: 403 });
    }
    if (decision !== "allow" && decision !== "deny") {
      return new Response("Expected allow or deny", { status: 400 });
    }
    if (!(await this.kv.takeJson<Consent>("consent", consentId))) {
      return new Response("Invalid or expired consent", { status: 403 });
    }
    const clearCookie = this.handshakeCookie(cookieName, "", 0);
    if (decision === "deny") {
      const response = this.pages.continuation(this.clientRedirect(pending.params, { error: "access_denied" }), decision);
      response.headers.append("Set-Cookie", clearCookie);
      return response;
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
    await this.kv.setJson("callback", transaction.state, transaction, this.config.oauth.handshakeTtlMs);
    const response = this.pages.continuation(url, decision);
    response.headers.append("Set-Cookie", clearCookie);
    response.headers.append(
      "Set-Cookie",
      this.handshakeCookie(`${this.cookiePrefix}callback-${transaction.state}`, transaction.browserSecret),
    );
    return response;
  }

  async callback(req: Request, url: URL): Promise<Response> {
    const [state, duplicate] = url.searchParams.getAll("state");
    if (!state || duplicate !== undefined) {
      return new Response("Invalid or expired callback", { status: 400 });
    }
    const pending = await this.kv.getJson<Callback>("callback", state);
    const cookieName = `${this.cookiePrefix}callback-${state}`;
    if (!pending || !sameSecret(browserCookie(req, cookieName), pending.browserSecret)) {
      return new Response("Invalid or expired callback", { status: 400 });
    }
    if (!(await this.kv.takeJson<Callback>("callback", pending.state))) {
      return new Response("Invalid or expired callback", { status: 400 });
    }
    let response: Response;
    try {
      const callbackUrl = new URL(this.config.callbackUrl);
      callbackUrl.search = url.search;
      const tokens = await this.keycloak.exchangeCode(callbackUrl, pending);
      await this.keycloak.verifyAccessToken(tokens.access_token);
      const code = secret();
      await this.kv.setJson<Code>(
        "code",
        code,
        { clientId: pending.clientId, params: pending.params, scopes: pending.scopes, tokens },
        this.config.oauth.codeTtlMs,
      );
      response = this.finishCallbackRedirect(this.clientRedirect(pending.params, { code }), "complete");
    } catch (error) {
      console.error("Keycloak callback failed:", error);
      const isInvalidToken =
        OAuthError.isInstance(error) && error.code === OAuthErrorCode.InvalidToken;
      const denied =
        (error instanceof AuthorizationResponseError && error.error === "access_denied") ||
        isInvalidToken;
      const params = denied
        ? {
            error: "access_denied",
            error_description: isInvalidToken
              ? "The Keycloak access token did not contain a verified user"
              : "Keycloak login was denied",
          }
        : {
            error: "server_error",
            error_description: "Keycloak login could not be completed",
          };
      response = this.finishCallbackRedirect(
        this.clientRedirect(pending.params, params),
        denied ? "deny" : "error",
      );
    }
    response.headers.append("Set-Cookie", this.handshakeCookie(cookieName, "", 0));
    return response;
  }

  redirectError(redirectUri: string, error: OAuthError, state?: string): Response {
    const destination = new URL(redirectUri);
    destination.searchParams.set("error", error.code);
    destination.searchParams.set("error_description", error.message);
    if (error.errorUri) {
      destination.searchParams.set("error_uri", error.errorUri);
    }
    if (state !== undefined) {
      destination.searchParams.set("state", state);
    }
    return this.finishCallbackRedirect(destination, error.code === OAuthErrorCode.AccessDenied ? "deny" : "error");
  }

  private finishCallbackRedirect(
    destination: URL,
    outcome: "complete" | "deny" | "error",
  ): Response {
    if (destination.protocol === "https:" || destination.protocol === "http:") {
      return new Response(null, { status: 302, headers: { Location: destination.href } });
    }
    return this.pages.continuation(destination, outcome);
  }

  private handshakeCookie(name: string, value: string, maxAge = Math.ceil(this.config.oauth.handshakeTtlMs / 1000)): string {
    return stringifySetCookie({ name, value, maxAge, httpOnly: true, secure: this.secureCookies, sameSite: "lax", path: "/" });
  }

  private clientRedirect(params: StoredAuthorizationParams, values: Record<string, string>): URL {
    const redirect = new URL(params.redirectUri);
    for (const [name, value] of Object.entries(values)) redirect.searchParams.set(name, value);
    if (params.state !== undefined) redirect.searchParams.set("state", params.state);
    return redirect;
  }

  async exchangeAuthorizationCode(
    client: OAuthClientInformationFull,
    code: string,
    codeVerifier: string,
    redirectUri?: string,
    resource?: URL,
  ): Promise<OAuthTokens> {
    this.validateResource(resource);
    const pending = await this.kv.getJson<Code>("code", code);
    if (!pending || pending.clientId !== client.client_id) {
      throw new OAuthError(OAuthErrorCode.InvalidGrant, "Invalid authorization code");
    }
    const consumed = await this.kv.takeJson<Code>("code", code);
    if (!consumed) {
      throw new OAuthError(OAuthErrorCode.InvalidGrant, "Invalid authorization code");
    }
    const redirectValid =
      consumed.params.redirectUriExplicit === false
        ? redirectUri === undefined || redirectUri === consumed.params.redirectUri
        : redirectUri === consumed.params.redirectUri;
    if (!redirectValid) {
      throw new OAuthError(OAuthErrorCode.InvalidGrant, "Invalid redirect URI");
    }
    if (!verifyS256Pkce(codeVerifier, consumed.params.codeChallenge)) {
      throw new OAuthError(OAuthErrorCode.InvalidGrant, "code_verifier does not match the challenge");
    }
    let expiresAt: number | undefined;
    try {
      expiresAt = (await this.keycloak.verifyAccessToken(consumed.tokens.access_token)).expiresAt;
    } catch (error) {
      console.error("Keycloak access token verification failed during code exchange:", error);
      if (OAuthError.isInstance(error) && error.code === OAuthErrorCode.ServerError) throw error;
      throw new OAuthError(OAuthErrorCode.InvalidGrant, "Keycloak access token is no longer valid");
    }
    const expiresIn = expiresAt === undefined ? 0 : Math.floor(expiresAt - this.config.now() / 1000);
    if (expiresIn <= 0) {
      throw new OAuthError(OAuthErrorCode.InvalidGrant, "Keycloak access token has expired");
    }
    await this.rememberRefreshToken(client.client_id, consumed.tokens, consumed.scopes);
    return { ...consumed.tokens, expires_in: expiresIn };
  }

  async exchangeRefreshToken(
    client: OAuthClientInformationFull,
    refreshToken: string,
    scopes?: string[],
    resource?: URL,
  ): Promise<OAuthTokens> {
    this.validateResource(resource);
    const key = fingerprint(refreshToken);
    const owner = await this.kv.getJson<RefreshOwner>("refresh", key);
    if (!owner || owner.clientId !== client.client_id) {
      throw new OAuthError(OAuthErrorCode.InvalidGrant, "Invalid refresh token");
    }
    const requestedScopes = parseScopes(scopes);
    if (requestedScopes.some((scope) => !owner.scopes.includes(scope))) {
      throw new OAuthError(OAuthErrorCode.InvalidScope, "Refresh cannot expand the original scopes");
    }
    const allowedScopes = requestedScopes.length > 0 ? requestedScopes : owner.scopes;
    let tokens: KeycloakTokens;
    try {
      tokens = await this.keycloak.refresh(
        refreshToken,
        allowedScopes.length > 0 ? allowedScopes : undefined,
      );
      await this.keycloak.verifyAccessToken(tokens.access_token);
    } catch (error) {
      if (error instanceof ResponseBodyError && error.error === "invalid_grant") {
        await this.kv.delete("refresh", key);
        throw new OAuthError(OAuthErrorCode.InvalidGrant, "Keycloak rejected the refresh token");
      }
      if (OAuthError.isInstance(error) && error.code === OAuthErrorCode.InvalidToken) {
        await this.kv.delete("refresh", key);
        throw new OAuthError(
          OAuthErrorCode.InvalidGrant,
          "Refreshed Keycloak access token did not satisfy verification requirements",
        );
      }
      console.error("Keycloak refresh or access token verification failed:", error);
      throw new OAuthError(OAuthErrorCode.ServerError, "Could not refresh the Keycloak token");
    }
    if (tokens.refresh_token) {
      await this.kv.delete("refresh", key);
    }
    await this.rememberRefreshToken(client.client_id, tokens, allowedScopes);
    return tokens;
  }

  private async rememberRefreshToken(
    clientId: string,
    tokens: KeycloakTokens,
    allowedScopes: string[],
  ): Promise<void> {
    if (!tokens.refresh_token) return;
    let ttlMs: number | undefined;
    if (tokens.refresh_expires_in !== undefined && tokens.refresh_expires_in !== 0) {
      if (tokens.refresh_expires_in < 0 || !Number.isFinite(tokens.refresh_expires_in)) {
        return;
      }
      ttlMs = tokens.refresh_expires_in * 1000;
    }
    const grantedScopes = parseScopes(tokens.scope);
    const scopes =
      grantedScopes.length > 0
        ? grantedScopes.filter((scope) => allowedScopes.includes(scope))
        : [...allowedScopes];
    await this.kv.setJson("refresh", fingerprint(tokens.refresh_token), { clientId, scopes }, ttlMs);
  }

  async verifyAccessToken(token: string): Promise<AuthInfo> {
    try {
      return await this.keycloak.verifyAccessToken(token);
    } catch (error) {
      if (OAuthError.isInstance(error) && error.code === OAuthErrorCode.ServerError) {
        console.error("Keycloak access token verification failed:", error);
      }
      throw error;
    }
  }
}
