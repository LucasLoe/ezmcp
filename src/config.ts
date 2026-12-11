import { z } from "zod";
import type { JWSAlgorithm, JWTPayload } from "jose";
import type {
  CreateMcpHandlerOptions,
  McpRequestContext,
  McpServer,
  OAuthClientInformationFull,
  ServerOptions,
} from "@modelcontextprotocol/server";
import type { Keycloak } from "./auth/keycloak.js";
import type { EzMcpKvStore } from "./store.js";

export const DEFAULT_OIDC_SCOPES = ["openid", "profile", "email"] as const;
export const DEFAULT_IDE_SCHEMES = ["vscode:", "vscode-insiders:", "cursor:", "windsurf:"] as const;
export const DEFAULT_JWT_ALGORITHMS: readonly JWSAlgorithm[] = [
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
];

const DEFAULT_CLIENT_TTL_MS = 30 * 24 * 60 * 60_000;
const DEFAULT_HANDSHAKE_TTL_MS = 5 * 60_000;
const DEFAULT_CODE_TTL_MS = 2 * 60_000;
const DEFAULT_MAX_CLIENT_NAME_LENGTH = 120;
const FORBIDDEN_REDIRECT_SCHEMES = new Set(["javascript:", "data:", "vbscript:"]);
const RESERVED_ROUTE_PATHS = new Set([
  "/authorize",
  "/token",
  "/register",
  "/consent",
  "/callback",
  "/_mcp-ui",
  "/_mcp-ui/styles.css",
]);

/**
 * Split, trim, deduplicate, and drop empty scope tokens.
 */
export function parseScopes(scope?: string | readonly string[]): string[] {
  if (!scope) return [];
  const parts =
    typeof scope === "string"
      ? scope.split(/\s+/)
      : scope.flatMap((part) => part.split(/\s+/));
  return [...new Set(parts.filter(Boolean))];
}

export interface KeycloakConfig {
  issuer: string | URL;
  clientId: string;
  clientSecret: string;
  clientAuthMethod?: "client_secret_basic" | "client_secret_post";
  audience?: string | string[];
  expectedAzp?: string | false;
  requireVerifiedEmail?: boolean;
  algorithms?: JWSAlgorithm[];
  extractIdentity?: (payload: JWTPayload) => Record<string, unknown>;
}

export interface NormalizedKeycloakConfig {
  issuer: URL;
  clientId: string;
  clientSecret: string;
  clientAuthMethod: "client_secret_basic" | "client_secret_post";
  audience?: string | string[];
  expectedAzp: string | false;
  requireVerifiedEmail: boolean;
  algorithms: JWSAlgorithm[];
  extractIdentity?: (payload: JWTPayload) => Record<string, unknown>;
}

export interface EzMcpProtocolOptions {
  serverOptions?: ServerOptions;
  handlerOptions?: CreateMcpHandlerOptions;
}

export interface EzMcpOAuthOptions {
  scopes?: string[];
  defaultScopes?: string[];
  allowedRedirectSchemes?: string[];
  allowDynamicClientRegistration?: boolean;
  staticClients?: OAuthClientInformationFull[];
  maxClientNameLength?: number;
  clientTtlMs?: number | null;
  handshakeTtlMs?: number;
  codeTtlMs?: number;
}

export interface EzMcpUiOptions {
  directory?: string;
  permissionsSummary?: string;
}

export interface EzMcpHttpOptions {
  allowedOrigins?: string[];
}

export interface EzMcpOptions {
  publicUrl: string | URL;
  mcpPath?: string;
  appName?: string;
  server: { name: string; version: string };
  setupServer: (server: McpServer, ctx: McpRequestContext) => void | Promise<void>;
  mcp?: EzMcpProtocolOptions;
  keycloak: KeycloakConfig | Keycloak;
  store?: EzMcpKvStore;
  storeKeyPrefix?: string;
  ui?: EzMcpUiOptions;
  oauth?: EzMcpOAuthOptions;
  http?: EzMcpHttpOptions;
  now?: () => number;
}

export interface NormalizedConfig {
  publicUrl: URL;
  mcpPath: string;
  resourceUrl: URL;
  callbackUrl: URL;
  appName: string;
  server: { name: string; version: string };
  setupServer: (server: McpServer, ctx: McpRequestContext) => void | Promise<void>;
  mcp: {
    serverOptions?: ServerOptions;
    handlerOptions?: CreateMcpHandlerOptions;
  };
  storeKeyPrefix: string;
  ui: {
    directory?: string;
    permissionsSummary?: string;
  };
  oauth: {
    scopes: string[];
    defaultScopes: string[];
    allowedRedirectSchemes: Set<string>;
    allowDynamicClientRegistration: boolean;
    staticClients: OAuthClientInformationFull[];
    maxClientNameLength: number;
    clientTtlMs: number | null;
    handshakeTtlMs: number;
    codeTtlMs: number;
  };
  allowedOrigins: Set<string>;
  now: () => number;
}

export interface EnvConfig {
  publicUrl: URL;
  mcpPath: string;
  appName?: string;
  ui?: EzMcpUiOptions;
  keycloak: KeycloakConfig;
  oauth?: Pick<EzMcpOAuthOptions, "scopes">;
}

export function isLoopbackHostname(hostname: string): boolean {
  return ["localhost", "127.0.0.1"].includes(hostname);
}

function normalizePublicUrl(value: string | URL): URL {
  const url = value instanceof URL ? new URL(value.href) : new URL(value);
  if (
    url.username ||
    url.password ||
    url.search ||
    url.hash ||
    url.pathname !== "/"
  ) {
    throw new Error("publicUrl must be an origin without a path, credentials, query, or fragment");
  }
  if (url.protocol !== "https:" && !(url.protocol === "http:" && isLoopbackHostname(url.hostname))) {
    throw new Error("publicUrl must use HTTPS (HTTP is allowed on loopback for development)");
  }
  return url;
}

function normalizeMcpPath(value: string, label: string): string {
  if (!value.startsWith("/") || value.startsWith("//") || /[\s\\?#]/.test(value)) {
    throw new Error(`${label} must be an absolute path without a query, fragment, or whitespace`);
  }
  const path = new URL(value, "https://localhost").pathname.replace(/\/+$/, "") || "/";
  if (path.startsWith("//")) throw new Error(`${label} must resolve to a path on publicUrl`);
  if (path === "/") {
    throw new Error(`${label} cannot be "/"`);
  }
  if (
    RESERVED_ROUTE_PATHS.has(path) ||
    path === "/.well-known" ||
    path.startsWith("/.well-known/")
  ) {
    throw new Error(`${label} cannot use reserved OAuth/UI path "${path}"`);
  }
  return path;
}

function normalizeAudience(audience?: string | string[]): string | string[] | undefined {
  if (audience === undefined) return undefined;
  if (typeof audience === "string") {
    const trimmed = audience.trim();
    if (!trimmed) throw new Error("keycloak.audience must not be empty");
    return trimmed;
  }
  const list = audience.map((item) => item.trim()).filter(Boolean);
  if (list.length === 0) throw new Error("keycloak.audience must not be empty");
  return list;
}

export function normalizeKeycloakConfig(config: KeycloakConfig): NormalizedKeycloakConfig {
  const issuer = config.issuer instanceof URL ? new URL(config.issuer.href) : new URL(config.issuer);
  if (
    issuer.protocol !== "https:" ||
    issuer.username ||
    issuer.password ||
    issuer.search ||
    issuer.hash
  ) {
    throw new Error("keycloak.issuer must be an HTTPS realm URL");
  }
  if (!config.clientId) {
    throw new Error("keycloak.clientId must not be empty");
  }
  if (!config.clientSecret) {
    throw new Error("keycloak.clientSecret must not be empty");
  }
  if (typeof config.expectedAzp === "string" && !config.expectedAzp) {
    throw new Error("keycloak.expectedAzp must not be empty when specified");
  }
  const algorithms = config.algorithms ? [...config.algorithms] : [...DEFAULT_JWT_ALGORITHMS];
  if (algorithms.length === 0) {
    throw new Error("keycloak.algorithms must include at least one algorithm");
  }
  return {
    issuer,
    clientId: config.clientId,
    clientSecret: config.clientSecret,
    clientAuthMethod: config.clientAuthMethod ?? "client_secret_basic",
    audience: normalizeAudience(config.audience),
    expectedAzp: config.expectedAzp === undefined ? config.clientId : config.expectedAzp,
    requireVerifiedEmail: config.requireVerifiedEmail ?? true,
    algorithms,
    extractIdentity: config.extractIdentity,
  };
}

function assertPositiveTtl(value: number, label: string): number {
  if (!Number.isFinite(value) || value <= 0) {
    throw new Error(`${label} must be a positive finite number`);
  }
  return value;
}

function normalizeSchemes(schemes: readonly string[]): Set<string> {
  const normalized = new Set<string>();
  for (const raw of schemes) {
    const trimmed = raw.trim().toLowerCase();
    const scheme = trimmed.endsWith(":") ? trimmed : `${trimmed}:`;
    if (!/^[a-z][a-z0-9+.-]*:$/.test(scheme) || FORBIDDEN_REDIRECT_SCHEMES.has(scheme)) {
      throw new Error(`Invalid or forbidden redirect URI scheme: ${raw}`);
    }
    normalized.add(scheme);
  }
  return normalized;
}

export function normalizeConfig(options: EzMcpOptions): NormalizedConfig {
  const publicUrl = normalizePublicUrl(options.publicUrl);
  const mcpPath = normalizeMcpPath(options.mcpPath ?? "/mcp", "mcpPath");
  const appName = (options.appName ?? "MCP Server").trim();
  if (!appName) {
    throw new Error("appName must not be empty");
  }
  if (!options.server.name.trim() || !options.server.version.trim()) {
    throw new Error("server.name and server.version must not be empty");
  }

  const scopes = parseScopes(options.oauth?.scopes ?? DEFAULT_OIDC_SCOPES);
  if (scopes.length === 0) {
    throw new Error("oauth.scopes must include at least one scope");
  }
  if (!scopes.includes("openid")) {
    throw new Error('oauth.scopes must include "openid"');
  }
  const defaultScopes = parseScopes(options.oauth?.defaultScopes ?? scopes);
  if (defaultScopes.length === 0) {
    throw new Error("oauth.defaultScopes must include at least one scope");
  }
  if (defaultScopes.some((scope) => !scopes.includes(scope))) {
    throw new Error("oauth.defaultScopes must be a subset of oauth.scopes");
  }
  if (!defaultScopes.includes("openid")) {
    throw new Error('oauth.defaultScopes must include "openid"');
  }

  const allowedRedirectSchemes = normalizeSchemes(
    options.oauth?.allowedRedirectSchemes ?? DEFAULT_IDE_SCHEMES,
  );
  const maxClientNameLength = options.oauth?.maxClientNameLength ?? DEFAULT_MAX_CLIENT_NAME_LENGTH;
  if (!Number.isInteger(maxClientNameLength) || maxClientNameLength <= 0) {
    throw new Error("oauth.maxClientNameLength must be a positive integer");
  }

  const clientTtlMs =
    options.oauth?.clientTtlMs === null
      ? null
      : assertPositiveTtl(options.oauth?.clientTtlMs ?? DEFAULT_CLIENT_TTL_MS, "oauth.clientTtlMs");
  const handshakeTtlMs = assertPositiveTtl(
    options.oauth?.handshakeTtlMs ?? DEFAULT_HANDSHAKE_TTL_MS,
    "oauth.handshakeTtlMs",
  );
  const codeTtlMs = assertPositiveTtl(
    options.oauth?.codeTtlMs ?? DEFAULT_CODE_TTL_MS,
    "oauth.codeTtlMs",
  );

  const allowedOrigins = new Set<string>([publicUrl.origin]);
  for (const rawOrigin of options.http?.allowedOrigins ?? []) {
    const parsedOrigin = new URL(rawOrigin).origin;
    if (parsedOrigin === "null") {
      throw new Error(`Invalid allowed origin: ${rawOrigin}`);
    }
    allowedOrigins.add(parsedOrigin);
  }

  return {
    publicUrl,
    mcpPath,
    resourceUrl: new URL(mcpPath, publicUrl),
    callbackUrl: new URL("/callback", publicUrl),
    appName,
    server: options.server,
    setupServer: options.setupServer,
    mcp: {
      serverOptions: options.mcp?.serverOptions,
      handlerOptions: options.mcp?.handlerOptions,
    },
    storeKeyPrefix: options.storeKeyPrefix ?? "ezmcp:",
    ui: {
      directory: options.ui?.directory,
      permissionsSummary: options.ui?.permissionsSummary,
    },
    oauth: {
      scopes,
      defaultScopes,
      allowedRedirectSchemes,
      allowDynamicClientRegistration: options.oauth?.allowDynamicClientRegistration ?? true,
      staticClients: options.oauth?.staticClients ? [...options.oauth.staticClients] : [],
      maxClientNameLength,
      clientTtlMs,
      handshakeTtlMs,
      codeTtlMs,
    },
    allowedOrigins,
    now: options.now ?? Date.now,
  };
}

const environmentSchema = z.object({
  MCP_PUBLIC_URL: z.url().default("http://localhost:3000"),
  MCP_PATH: z.string().trim().min(1).default("/mcp"),
  MCP_APP_NAME: z.string().trim().min(1).max(120).optional(),
  MCP_UI_DIR: z.string().trim().min(1).optional(),
  KEYCLOAK_ISSUER: z.url(),
  KEYCLOAK_CLIENT_ID: z.string().min(1),
  KEYCLOAK_CLIENT_SECRET: z.string().min(1),
  KEYCLOAK_SCOPES: z.string().trim().optional(),
  KEYCLOAK_AUDIENCE: z.string().trim().optional(),
});

/** Load the core options from environment variables. */
export function loadEnvConfig(env: NodeJS.ProcessEnv = process.env): EnvConfig {
  const values = environmentSchema.parse(env);
  const publicUrl = normalizePublicUrl(values.MCP_PUBLIC_URL);
  const mcpPath = normalizeMcpPath(values.MCP_PATH, "MCP_PATH");

  const keycloak = normalizeKeycloakConfig({
    issuer: values.KEYCLOAK_ISSUER,
    clientId: values.KEYCLOAK_CLIENT_ID,
    clientSecret: values.KEYCLOAK_CLIENT_SECRET,
    audience: values.KEYCLOAK_AUDIENCE
      ? values.KEYCLOAK_AUDIENCE.split(",").map((part) => part.trim()).filter(Boolean)
      : undefined,
  });

  const scopes = parseScopes(values.KEYCLOAK_SCOPES);

  return {
    publicUrl,
    mcpPath,
    ...(values.MCP_APP_NAME !== undefined ? { appName: values.MCP_APP_NAME } : {}),
    ...(values.MCP_UI_DIR !== undefined ? { ui: { directory: values.MCP_UI_DIR } } : {}),
    keycloak: {
      issuer: keycloak.issuer,
      clientId: keycloak.clientId,
      clientSecret: keycloak.clientSecret,
      ...(keycloak.audience !== undefined
        ? {
            audience:
              Array.isArray(keycloak.audience) && keycloak.audience.length === 1
                ? keycloak.audience[0]
                : keycloak.audience,
          }
        : {}),
    },
    ...(scopes.length > 0 ? { oauth: { scopes } } : {}),
  };
}
