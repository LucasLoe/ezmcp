import { z } from "zod";

const environment = z.object({
  PORT: z.coerce.number().int().min(1).max(65535).default(3000),
  MCP_PUBLIC_URL: z.url().default("http://localhost:3000"),
  MCP_APP_NAME: z.string().trim().min(1).max(120).optional(),
  MCP_UI_DIR: z.string().trim().min(1).optional(),
  KEYCLOAK_ISSUER: z.url(),
  KEYCLOAK_CLIENT_ID: z.string().min(1),
  KEYCLOAK_CLIENT_SECRET: z.string().min(1),
});

export class ConfigError extends Error {}

export type Config = {
  port: number;
  publicUrl: URL;
  resourceUrl: URL;
  callbackUrl: URL;
  appName?: string;
  uiDirectory?: string;
  keycloakIssuer: URL;
  keycloakClientId: string;
  keycloakClientSecret: string;
};

export function loadConfig(env: NodeJS.ProcessEnv = process.env): Config {
  const values = environment.parse(env);
  const publicUrl = new URL(values.MCP_PUBLIC_URL);
  const keycloakIssuer = new URL(values.KEYCLOAK_ISSUER);

  if (
    publicUrl.username || publicUrl.password || publicUrl.search ||
    publicUrl.hash || publicUrl.pathname !== "/"
  ) {
    throw new ConfigError("MCP_PUBLIC_URL must be an origin without a path, credentials, query, or fragment");
  }

  const isLocal = ["localhost", "127.0.0.1", "[::1]"].includes(publicUrl.hostname);
  if (publicUrl.protocol !== "https:" && !(publicUrl.protocol === "http:" && isLocal)) {
    throw new ConfigError("MCP_PUBLIC_URL must use HTTPS (HTTP is allowed on loopback for development)");
  }
  if (
    keycloakIssuer.protocol !== "https:" || keycloakIssuer.username ||
    keycloakIssuer.password || keycloakIssuer.search || keycloakIssuer.hash
  ) {
    throw new ConfigError("KEYCLOAK_ISSUER must be an HTTPS realm URL");
  }

  return {
    port: values.PORT,
    publicUrl,
    resourceUrl: new URL("/mcp", publicUrl),
    callbackUrl: new URL("/callback", publicUrl),
    appName: values.MCP_APP_NAME,
    uiDirectory: values.MCP_UI_DIR,
    keycloakIssuer,
    keycloakClientId: values.KEYCLOAK_CLIENT_ID,
    keycloakClientSecret: values.KEYCLOAK_CLIENT_SECRET,
  };
}
