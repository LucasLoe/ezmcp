export { createEzMcp, type EzMcp } from "./server.js";
export {
  DEFAULT_IDE_SCHEMES,
  DEFAULT_JWT_ALGORITHMS,
  DEFAULT_OIDC_SCOPES,
  loadEnvConfig,
  normalizeConfig,
  parseScopes,
  type EnvConfig,
  type EzMcpHttpOptions,
  type EzMcpOAuthOptions,
  type EzMcpOptions,
  type EzMcpProtocolOptions,
  type EzMcpUiOptions,
  type KeycloakConfig,
  type NormalizedConfig,
  type NormalizedKeycloakConfig,
} from "./config.js";
export { MemoryKvStore, type EzMcpKvStore, type MemoryKvStoreOptions } from "./store.js";
export {
  connectKeycloak,
  isKeycloakClient,
  type Keycloak,
  type KeycloakTokens,
  type UpstreamTransaction,
} from "./auth/keycloak.js";
export { KeycloakOAuthProvider, verifyS256Pkce, type AuthorizationParams } from "./auth/provider.js";
export { redirectUriMatches } from "./auth/router.js";
export { ConsentUiConfigError, createConsentPages, type ConsentPageOptions } from "./auth/consent.js";
export { createEzMcpHandler, type McpHandlerConfig } from "./mcp.js";

export {
  McpServer,
  OAuthError,
  OAuthErrorCode,
  type AuthInfo,
  type CreateMcpHandlerOptions,
  type McpHttpHandler,
  type McpRequestContext,
  type OAuthClientInformationFull,
  type OAuthMetadata,
  type OAuthTokens,
  type ServerOptions,
} from "@modelcontextprotocol/server";
