import { InvalidTokenError, ServerError } from "@modelcontextprotocol/sdk/server/auth/errors.js";
import { errors as joseErrors } from "jose";
import { ClientError, ResponseBodyError } from "openid-client";
import { ZodError } from "zod";
import { ConsentUiConfigError } from "./auth/consent.js";
import { ConfigError } from "./config.js";

const SAFE_CODES = new Set([
  "EADDRINUSE", "EACCES", "ECONNREFUSED", "ECONNRESET", "ENOTFOUND",
  "ETIMEDOUT", "EAI_AGAIN", "UND_ERR_CONNECT_TIMEOUT",
  "OAUTH_TIMEOUT", "OAUTH_ABORT",
  "OAUTH_INVALID_RESPONSE", "OAUTH_RESPONSE_IS_NOT_CONFORM",
  "OAUTH_RESPONSE_IS_NOT_JSON", "OAUTH_PARSE_ERROR",
  "OAUTH_JWT_CLAIM_COMPARISON_FAILED", "OAUTH_JWT_TIMESTAMP_CHECK_FAILED",
  "ERR_JWT_EXPIRED", "ERR_JWT_CLAIM_VALIDATION_FAILED", "ERR_JWT_INVALID",
  "ERR_JWKS_TIMEOUT", "ERR_JWKS_NO_MATCHING_KEY", "ERR_JWKS_INVALID", "ERR_JWK_INVALID",
  "ERR_JWS_SIGNATURE_VERIFICATION_FAILED", "ERR_JWS_INVALID",
  "ERR_JOSE_ALG_NOT_ALLOWED", "ERR_JOSE_NOT_SUPPORTED", "ERR_JOSE_GENERIC",
]);
const SAFE_OAUTH_ERRORS = new Set([
  "invalid_request", "invalid_client", "invalid_grant", "invalid_scope",
  "unauthorized_client", "unsupported_grant_type", "access_denied",
  "server_error", "temporarily_unavailable",
]);
const SAFE_JWT_CLAIMS = new Set([
  "iss", "sub", "exp", "nbf", "iat", "azp", "typ", "email", "email_verified", "aud",
]);
const SAFE_JWT_REASONS = new Set([
  "check_failed", "invalid", "mismatch", "missing", "unspecified",
]);
const CONFIG_FIELDS = new Set([
  "PORT", "MCP_PUBLIC_URL", "MCP_APP_NAME", "MCP_UI_DIR",
  "KEYCLOAK_ISSUER", "KEYCLOAK_CLIENT_ID", "KEYCLOAK_CLIENT_SECRET",
]);

// Error messages, causes and upstream response bodies can contain credentials.
// Only emit known categories and codes, never arbitrary error properties.
export function logError(context: string, error: unknown): void {
  const details: string[] = [];
  let current: unknown = error;
  for (let depth = 0; depth < 5 && current instanceof Error; depth++) {
    if (current instanceof ZodError) {
      const fields = current.issues
        .map((issue) => issue.path[0])
        .filter((field): field is string => typeof field === "string" && CONFIG_FIELDS.has(field));
      details.push(fields.length ? `invalid configuration: ${[...new Set(fields)].join(", ")}` : "validation error");
    } else if (current instanceof ConfigError || current instanceof ConsentUiConfigError) {
      details.push(current.message);
    } else if (current instanceof InvalidTokenError || current instanceof ServerError) {
      details.push(current.message);
    } else if (current instanceof ResponseBodyError) {
      const oauthError = SAFE_OAUTH_ERRORS.has(current.error) ? current.error : "unknown";
      const status = Number.isInteger(current.status) && current.status >= 100 && current.status <= 599
        ? current.status
        : "unknown";
      details.push(`OAuth response: ${oauthError}, HTTP ${status}`);
    } else if (current instanceof ClientError) {
      details.push("OIDC client error");
    } else if (current instanceof joseErrors.JWTClaimValidationFailed) {
      const claim = SAFE_JWT_CLAIMS.has(current.claim) ? current.claim : undefined;
      const reason = SAFE_JWT_REASONS.has(current.reason) ? current.reason : undefined;
      details.push(claim && reason ? `JWT claim error (${claim}: ${reason})` : "JWT verification error");
    } else if (current instanceof joseErrors.JOSEError) {
      details.push("JWT verification error");
    } else if (current instanceof TypeError) {
      details.push("type or network error");
    } else {
      details.push("error");
    }

    if ("code" in current && typeof current.code === "string" && SAFE_CODES.has(current.code)) {
      details.push(current.code);
    }
    current = current.cause;
  }
  console.error(`${context}: ${details.join("; ") || "unknown error"}`);
}
