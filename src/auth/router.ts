import { z } from "zod";
import { OAuthClientMetadataSchema } from "@modelcontextprotocol/core";
import { OAuthError, OAuthErrorCode, oauthMetadataResponse, type OAuthMetadata } from "@modelcontextprotocol/server";
import { isLoopbackHostname, parseScopes, type NormalizedConfig } from "../config.js";
import { consentStylesPath, sameSecret } from "./consent.js";
import { validateRedirectUri, type KeycloakOAuthProvider } from "./provider.js";

/** Match registered redirect URIs, allowing variable HTTP loopback ports (RFC 8252). */
export function redirectUriMatches(requested: string, registered: string): boolean {
  const req = URL.parse(requested);
  const reg = URL.parse(registered);
  if (!req || !reg || req.username || req.password || req.hash) return false;
  return requested === registered || (
    req.protocol === "http:" &&
    reg.protocol === "http:" &&
    isLoopbackHostname(req.hostname) &&
    req.hostname === reg.hostname &&
    req.pathname === reg.pathname &&
    req.search === reg.search
  );
}

const clientParams = z.object({
  client_id: z.string().min(1),
  redirect_uri: z.string().refine((value) => URL.canParse(value), "redirect_uri must be a valid URL").optional(),
});

const authorizationParams = z.object({
  response_type: z.literal("code"),
  code_challenge: z.string().regex(/^[A-Za-z0-9_-]{43}$/, "code_challenge must be a 43-character base64url S256 digest"),
  code_challenge_method: z.literal("S256"),
  scope: z.string().optional(),
  state: z.string().optional(),
  resource: z.url().optional(),
});

const clientCredentials = z.object({
  client_id: z.string().min(1),
  client_secret: z.string().optional(),
});
const tokenGrant = z.object({ grant_type: z.string().min(1) });
const authorizationCodeGrant = z.object({
  code: z.string().min(1),
  code_verifier: z.string().min(1),
  redirect_uri: z.string().optional(),
  resource: z.url().optional(),
});
const refreshTokenGrant = z.object({
  refresh_token: z.string().min(1),
  scope: z.string().optional(),
  resource: z.url().optional(),
});

function parseParams<Schema extends z.ZodType>(
  schema: Schema,
  input: unknown,
  errorCode = OAuthErrorCode.InvalidRequest,
): z.output<Schema> {
  const result = schema.safeParse(input);
  if (result.success) return result.data;
  const message = result.error.issues
    .map(({ path, message }) => path.length ? `${path.join(".")}: ${message}` : message)
    .join("; ")
    .replace(/[\r\n]+/g, " ");
  throw new OAuthError(errorCode, message);
}

function formParams(query: URLSearchParams): Record<string, string | null> {
  const params: Record<string, string | null> = Object.create(null);
  for (const [name, value] of query) {
    // Keep repeated parameters invalid instead of silently choosing a value.
    params[name] = Object.hasOwn(params, name) ? null : value;
  }
  return params;
}

const formMediaType = "application/x-www-form-urlencoded";

async function readBody(request: Request, mediaType: string, maxBytes: number): Promise<string> {
  if (request.headers.get("content-type")?.split(";")[0]?.trim().toLowerCase() !== mediaType) {
    throw Response.json({ error: "unsupported_media_type" }, { status: 415 });
  }
  if (!request.body) return "";
  const reader = request.body.getReader();
  const decoder = new TextDecoder();
  let bytes = 0;
  let text = "";
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) return text + decoder.decode();
      bytes += value.byteLength;
      if (bytes > maxBytes) {
        void reader.cancel().catch(() => {});
        throw Response.json({ error: "payload_too_large" }, { status: 413 });
      }
      text += decoder.decode(value, { stream: true });
    }
  } finally {
    reader.releaseLock();
  }
}

async function authorize(
  input: Record<string, string | null>,
  provider: KeycloakOAuthProvider,
  config: NormalizedConfig,
): Promise<Response> {
  const { client_id, redirect_uri } = parseParams(clientParams, input);
  const client = await provider.getClient(client_id);
  if (!client) throw new OAuthError(OAuthErrorCode.InvalidClient, "Invalid client_id");

  const redirectUri = redirect_uri ?? (client.redirect_uris.length === 1 ? client.redirect_uris[0] : undefined);
  if (!redirectUri) {
    throw new OAuthError(OAuthErrorCode.InvalidRequest, "redirect_uri must be specified when client has multiple registered URIs");
  }
  if (redirect_uri !== undefined && !client.redirect_uris.some((registered) => redirectUriMatches(redirectUri, registered))) {
    throw new OAuthError(OAuthErrorCode.InvalidRequest, "Unregistered redirect_uri");
  }
  validateRedirectUri(redirectUri, config.oauth.allowedRedirectSchemes, OAuthErrorCode.InvalidRequest);

  const state = input.state ?? undefined;
  try {
    const { scope, code_challenge, resource } = parseParams(authorizationParams, input);
    return await provider.authorize(client, {
      state,
      scopes: parseScopes(scope),
      redirectUri,
      redirectUriExplicit: redirect_uri !== undefined,
      codeChallenge: code_challenge,
      resource: resource ? new URL(resource) : undefined,
    });
  } catch (error) {
    if (OAuthError.isInstance(error)) return provider.redirectError(redirectUri, error, state);
    console.error("Authorization request failed:", error);
    return provider.redirectError(redirectUri, new OAuthError(OAuthErrorCode.ServerError, "Internal Server Error"), state);
  }
}

async function exchangeToken(
  input: Record<string, string | null>,
  provider: KeycloakOAuthProvider,
  config: NormalizedConfig,
): Promise<Response> {
  const { client_id, client_secret } = parseParams(clientCredentials, input);
  const client = await provider.getClient(client_id);
  if (!client) throw new OAuthError(OAuthErrorCode.InvalidClient, "Invalid client_id");
  if (client.client_secret) {
    if (!sameSecret(client_secret, client.client_secret)) {
      throw new OAuthError(OAuthErrorCode.InvalidClient, "Invalid client_secret");
    }
    const expiresAt = client.client_secret_expires_at ?? 0;
    if (expiresAt > 0 && expiresAt < Math.floor(config.now() / 1000)) {
      throw new OAuthError(OAuthErrorCode.InvalidClient, "Client secret has expired");
    }
  }

  switch (parseParams(tokenGrant, input).grant_type) {
    case "authorization_code": {
      const { code, code_verifier, redirect_uri, resource } = parseParams(authorizationCodeGrant, input);
      return Response.json(await provider.exchangeAuthorizationCode(
        client, code, code_verifier, redirect_uri, resource ? new URL(resource) : undefined,
      ));
    }
    case "refresh_token": {
      const { refresh_token, scope, resource } = parseParams(refreshTokenGrant, input);
      return Response.json(await provider.exchangeRefreshToken(
        client, refresh_token, parseScopes(scope), resource ? new URL(resource) : undefined,
      ));
    }
    default:
      throw new OAuthError(OAuthErrorCode.UnsupportedGrantType, "The grant type is not supported by this authorization server.");
  }
}

function oauthErrorResponse(error: unknown): Response {
  if (error instanceof Response) return error;
  if (OAuthError.isInstance(error)) {
    return Response.json(error.toResponseObject(), { status: error.code === OAuthErrorCode.ServerError ? 500 : 400 });
  }
  console.error("OAuth request failed:", error);
  return Response.json({ error: "server_error", error_description: "Internal Server Error" }, { status: 500 });
}

function methodNotAllowed(method: string, allow: string): Response {
  return Response.json(new OAuthError(OAuthErrorCode.MethodNotAllowed, `Method ${method} is not allowed`).toResponseObject(), {
    status: 405,
    headers: { Allow: allow },
  });
}

export function createOAuthProxyHandler(config: NormalizedConfig, provider: KeycloakOAuthProvider, stylesheet?: string) {
  const oauthMetadata: OAuthMetadata = {
    issuer: config.publicUrl.origin,
    authorization_endpoint: new URL("/authorize", config.publicUrl).href,
    response_types_supported: ["code"],
    code_challenge_methods_supported: ["S256"],
    token_endpoint: new URL("/token", config.publicUrl).href,
    token_endpoint_auth_methods_supported: ["client_secret_post", "none"],
    grant_types_supported: ["authorization_code", "refresh_token"],
    scopes_supported: config.oauth.scopes,
    ...(config.oauth.allowDynamicClientRegistration
      ? { registration_endpoint: new URL("/register", config.publicUrl).href }
      : {}),
  };
  const metadataOptions = {
    oauthMetadata,
    resourceServerUrl: config.resourceUrl,
    scopesSupported: config.oauth.scopes,
    resourceName: config.appName,
  };

  async function handle(request: Request, url: URL, path: string): Promise<Response | undefined> {
    switch (path) {
      case "/authorize": {
        if (request.method !== "GET" && request.method !== "POST") return methodNotAllowed(request.method, "GET, POST");
        const query = request.method === "GET"
          ? url.searchParams
          : new URLSearchParams(await readBody(request, formMediaType, 16 * 1024));
        return authorize(formParams(query), provider, config);
      }
      case "/consent":
        if (request.method !== "POST") return methodNotAllowed(request.method, "POST");
        return provider.consent(request, formParams(new URLSearchParams(await readBody(request, formMediaType, 8 * 1024))));
      case "/callback":
        if (request.method !== "GET") return methodNotAllowed(request.method, "GET");
        return provider.callback(request, url);
      case consentStylesPath:
        if (stylesheet === undefined) return;
        if (request.method !== "GET" && request.method !== "HEAD") return methodNotAllowed(request.method, "GET, HEAD");
        return new Response(request.method === "HEAD" ? null : stylesheet, {
          headers: { "Content-Type": "text/css; charset=utf-8" },
        });
      case "/token": {
        if (request.method === "OPTIONS") return new Response(null, { status: 204 });
        if (request.method !== "POST") return methodNotAllowed(request.method, "POST, OPTIONS");
        const form = await readBody(request, formMediaType, 16 * 1024);
        return exchangeToken(formParams(new URLSearchParams(form)), provider, config);
      }
      case "/register": {
        if (!config.oauth.allowDynamicClientRegistration) return;
        if (request.method === "OPTIONS") return new Response(null, { status: 204 });
        if (request.method !== "POST") return methodNotAllowed(request.method, "POST, OPTIONS");
        const body = await readBody(request, "application/json", 64 * 1024);
        let input: unknown;
        try {
          input = JSON.parse(body);
        } catch {
          throw new OAuthError(OAuthErrorCode.InvalidRequest, "Invalid JSON body");
        }
        const client = await provider.registerClient(parseParams(OAuthClientMetadataSchema, input, OAuthErrorCode.InvalidClientMetadata));
        return Response.json(client, { status: 201 });
      }
      default:
        return oauthMetadataResponse(request, metadataOptions);
    }
  }

  return async (request: Request, url: URL, path: string): Promise<Response | undefined> => {
    const response = await handle(request, url, path).catch(oauthErrorResponse);
    if (response && (path === "/token" || path === "/register")) {
      response.headers.set("Access-Control-Allow-Origin", "*");
      response.headers.set("Access-Control-Allow-Methods", "POST, OPTIONS");
      response.headers.set("Access-Control-Allow-Headers", "Content-Type, Authorization");
      if (path === "/token") response.headers.set("Pragma", "no-cache");
    }
    return response;
  };
}
