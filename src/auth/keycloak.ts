import * as oidc from "openid-client";
import { createRemoteJWKSet, errors as joseErrors, jwtVerify } from "jose";
import { InvalidTokenError, ServerError } from "@modelcontextprotocol/sdk/server/auth/errors.js";
import type { AuthInfo } from "@modelcontextprotocol/sdk/server/auth/types.js";
import type { OAuthTokens } from "@modelcontextprotocol/sdk/shared/auth.js";
import { ConfigError, type Config } from "../config.js";

export const OIDC_SCOPES = ["openid", "profile", "email"];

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

export function parseScopes(scope?: string | readonly string[]): string[] {
	if (!scope) return [];
	const parts =
		typeof scope === "string"
			? scope.split(/\s+/)
			: scope.flatMap((part) => part.split(/\s+/));
	return [...new Set(parts.filter(Boolean))];
}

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

export async function connectKeycloak(config: Config): Promise<Keycloak> {
	const client = await oidc.discovery(
		config.keycloakIssuer,
		config.keycloakClientId,
		config.keycloakClientSecret,
		oidc.ClientSecretBasic(config.keycloakClientSecret),
	);

	const jwksUri = client.serverMetadata().jwks_uri;
	if (!jwksUri) throw new ConfigError("Keycloak discovery did not include jwks_uri");

	const jwks = createRemoteJWKSet(new URL(jwksUri));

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
				redirect_uri: config.callbackUrl.href,
				scope: (scopes.length > 0 ? scopes : OIDC_SCOPES).join(" "),
				state: transaction.state,
				nonce: transaction.nonce,
				code_challenge: await oidc.calculatePKCECodeChallenge(transaction.codeVerifier),
				code_challenge_method: "S256",
			});
		},

		async exchangeCode(callbackUrl, transaction) {
			return tokens(
				await oidc.authorizationCodeGrant(client, callbackUrl, {
					expectedState: transaction.state,
					expectedNonce: transaction.nonce,
					pkceCodeVerifier: transaction.codeVerifier,
				}),
			);
		},

		async refresh(refreshToken, scopes) {
			const normalizedScopes = parseScopes(scopes);
			const parameters = normalizedScopes.length > 0 ? { scope: normalizedScopes.join(" ") } : undefined;
			return tokens(await oidc.refreshTokenGrant(client, refreshToken, parameters));
		},

		async verifyAccessToken(token) {
			try {
				const { payload } = await jwtVerify(token, jwks, {
					issuer: config.keycloakIssuer.href,
					algorithms: [
						"RS256",
						"RS384",
						"RS512",
						"PS256",
						"PS384",
						"PS512",
						"ES256",
						"ES384",
						"ES512",
						"EdDSA",
					],
					requiredClaims: ["sub", "exp", "azp", "typ", "email", "email_verified"],
				});
				if (
					payload.azp !== config.keycloakClientId ||
					payload.typ !== "Bearer" ||
					payload.email_verified !== true ||
					typeof payload.sub !== "string" ||
					!payload.sub ||
					typeof payload.email !== "string" ||
					!payload.email
				) {
					throw new InvalidTokenError(
						"Token must identify a verified user of the configured Keycloak client",
					);
				}

				return {
					token,
					clientId: config.keycloakClientId,
					expiresAt: payload.exp,
					scopes: parseScopes(typeof payload.scope === "string" ? payload.scope : undefined),
					extra: { subject: payload.sub, email: payload.email },
				};
			} catch (error) {
				if (error instanceof InvalidTokenError) {
					throw error;
				}
				if (error instanceof joseErrors.JOSEError && INVALID_TOKEN_JOSE_CODES.has(error.code)) {
					const invalidToken = new InvalidTokenError(
						"Invalid, expired, or unverified Keycloak access token",
					);
					invalidToken.cause = error;
					throw invalidToken;
				}
				const serverError = new ServerError("Could not verify Keycloak access token");
				serverError.cause = error;
				throw serverError;
			}
		},
	};
}
