import * as oidc from "openid-client";
import { createRemoteJWKSet, errors as joseErrors, jwtVerify } from "jose";
import {
  OAuthError,
  OAuthErrorCode,
  type AuthInfo,
  type OAuthTokens,
} from "@modelcontextprotocol/server";
import {
  DEFAULT_OIDC_SCOPES,
  normalizeKeycloakConfig,
  parseScopes,
  type KeycloakConfig,
  type NormalizedKeycloakConfig,
} from "../config.js";

const INVALID_TOKEN_JOSE_CODES = new Set([
  "ERR_JWT_EXPIRED",
  "ERR_JWT_CLAIM_VALIDATION_FAILED",
  "ERR_JWT_INVALID",
  "ERR_JWS_INVALID",
  "ERR_JWS_SIGNATURE_VERIFICATION_FAILED",
  "ERR_JOSE_ALG_NOT_ALLOWED",
  "ERR_JOSE_NOT_SUPPORTED",
  "ERR_JWKS_NO_MATCHING_KEY",
]);

export type UpstreamTransaction = {
  state: string;
  codeVerifier: string;
  nonce: string;
  scopes: string[];
};

export type KeycloakTokens = OAuthTokens & { refresh_expires_in?: number };

export interface Keycloak {
  authorizationUrl(transaction: UpstreamTransaction): Promise<URL>;
  exchangeCode(callbackUrl: URL, transaction: UpstreamTransaction): Promise<KeycloakTokens>;
  refresh(refreshToken: string, scopes?: string[]): Promise<KeycloakTokens>;
  verifyAccessToken(token: string): Promise<AuthInfo>;
}

export function isKeycloakClient(value: KeycloakConfig | Keycloak): value is Keycloak {
  return (
    typeof (value as Keycloak).authorizationUrl === "function" &&
    typeof (value as Keycloak).exchangeCode === "function" &&
    typeof (value as Keycloak).refresh === "function" &&
    typeof (value as Keycloak).verifyAccessToken === "function"
  );
}

export async function connectKeycloak(
  rawConfig: KeycloakConfig | NormalizedKeycloakConfig,
  rawCallbackUrl: string | URL,
): Promise<Keycloak> {
  const config = normalizeKeycloakConfig(rawConfig);
  const callbackUrl =
    rawCallbackUrl instanceof URL ? new URL(rawCallbackUrl.href) : new URL(rawCallbackUrl);

  const clientAuth =
    config.clientAuthMethod === "client_secret_post"
      ? oidc.ClientSecretPost(config.clientSecret)
      : oidc.ClientSecretBasic(config.clientSecret);

  const client = await oidc.discovery(
    config.issuer,
    config.clientId,
    config.clientSecret,
    clientAuth,
  );

  const metadata = client.serverMetadata();
  const jwksUri = metadata.jwks_uri;
  if (!jwksUri) throw new Error("Keycloak discovery did not include jwks_uri");
  const issuer = metadata.issuer ?? config.issuer.href;

  const jwks = createRemoteJWKSet(new URL(jwksUri));

  const requiredClaims = ["sub", "exp", "typ"];
  if (config.expectedAzp !== false) requiredClaims.push("azp");
  if (config.requireVerifiedEmail) requiredClaims.push("email", "email_verified");

  // Forward the original credentials
  function tokens(response: oidc.TokenEndpointResponse): KeycloakTokens {
    return {
      access_token: response.access_token,
      token_type: response.token_type,
      expires_in: response.expires_in,
      refresh_token: response.refresh_token,
      scope: response.scope,
      refresh_expires_in:
        typeof response.refresh_expires_in === "number" &&
        Number.isFinite(response.refresh_expires_in)
          ? response.refresh_expires_in
          : undefined,
    };
  }

  return {
    async authorizationUrl(transaction) {
      const scopes = parseScopes(transaction.scopes);
      return oidc.buildAuthorizationUrl(client, {
        redirect_uri: callbackUrl.href,
        scope: (scopes.length > 0 ? scopes : DEFAULT_OIDC_SCOPES).join(" "),
        state: transaction.state,
        nonce: transaction.nonce,
        code_challenge: await oidc.calculatePKCECodeChallenge(transaction.codeVerifier),
        code_challenge_method: "S256",
      });
    },

    async exchangeCode(incomingCallbackUrl, transaction) {
      return tokens(
        await oidc.authorizationCodeGrant(client, incomingCallbackUrl, {
          expectedState: transaction.state,
          expectedNonce: transaction.nonce,
          pkceCodeVerifier: transaction.codeVerifier,
        }),
      );
    },

    async refresh(refreshToken, scopes) {
      const normalizedScopes = parseScopes(scopes);
      const parameters =
        normalizedScopes.length > 0 ? { scope: normalizedScopes.join(" ") } : undefined;
      return tokens(await oidc.refreshTokenGrant(client, refreshToken, parameters));
    },

    async verifyAccessToken(token) {
      let payload: Awaited<ReturnType<typeof jwtVerify>>["payload"];
      try {
        ({ payload } = await jwtVerify(token, jwks, {
          issuer,
          algorithms: config.algorithms,
          requiredClaims,
          ...(config.audience !== undefined ? { audience: config.audience } : {}),
        }));
      } catch (error) {
        if (error instanceof joseErrors.JOSEError && INVALID_TOKEN_JOSE_CODES.has(error.code)) {
          const invalidToken = new OAuthError(
            OAuthErrorCode.InvalidToken,
            "Invalid, expired, or unverified Keycloak access token",
          );
          invalidToken.cause = error;
          throw invalidToken;
        }
        const serverError = new OAuthError(
          OAuthErrorCode.ServerError,
          "Could not verify Keycloak access token",
        );
        serverError.cause = error;
        throw serverError;
      }

      if (
        payload.typ !== "Bearer" ||
        typeof payload.sub !== "string" ||
        !payload.sub ||
        (config.expectedAzp !== false && payload.azp !== config.expectedAzp) ||
        (config.requireVerifiedEmail &&
          (payload.email_verified !== true ||
            typeof payload.email !== "string" ||
            !payload.email))
      ) {
        throw new OAuthError(
          OAuthErrorCode.InvalidToken,
          "Token must identify a verified user of the configured Keycloak client",
        );
      }

      let extra: Record<string, unknown>;
      if (config.extractIdentity) {
        try {
          extra = config.extractIdentity(payload);
        } catch (error) {
          if (
            OAuthError.isInstance(error) &&
            (error.code === OAuthErrorCode.InvalidToken ||
              error.code === OAuthErrorCode.InsufficientScope ||
              error.code === OAuthErrorCode.ServerError)
          ) {
            throw error;
          }
          const invalidToken = new OAuthError(
            OAuthErrorCode.InvalidToken,
            "Token did not satisfy identity requirements",
          );
          invalidToken.cause = error;
          throw invalidToken;
        }
      } else {
        extra = {
          subject: payload.sub,
          ...(typeof payload.email === "string" && payload.email ? { email: payload.email } : {}),
        };
      }

      return {
        token,
        clientId: config.clientId,
        expiresAt: payload.exp,
        scopes: parseScopes(typeof payload.scope === "string" ? payload.scope : undefined),
        extra,
      };
    },
  };
}
