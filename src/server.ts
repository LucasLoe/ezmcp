import { getOAuthProtectedResourceMetadataUrl, requireBearerAuth } from "@modelcontextprotocol/server";
import { createConsentPages } from "./auth/consent.js";
import { connectKeycloak, isKeycloakClient } from "./auth/keycloak.js";
import { KeycloakOAuthProvider } from "./auth/provider.js";
import { createOAuthProxyHandler } from "./auth/router.js";
import { normalizeConfig, type EzMcpOptions } from "./config.js";
import { createEzMcpHandler } from "./mcp.js";

export interface EzMcp {
  fetch(request: Request): Promise<Response>;
  close(): Promise<void>;
}

/** Create the Keycloak OAuth proxy and authenticated MCP endpoint for a Fetch host. */
export async function createEzMcp(options: EzMcpOptions): Promise<EzMcp> {
  const config = normalizeConfig(options);
  const keycloak = isKeycloakClient(options.keycloak)
    ? options.keycloak
    : await connectKeycloak(options.keycloak, config.callbackUrl);
  const pages = createConsentPages({
    appName: config.appName,
    uiDirectory: config.ui.directory,
    permissionsSummary: config.ui.permissionsSummary,
  });
  const provider = new KeycloakOAuthProvider(config, keycloak, options.store, pages);
  const oauth = createOAuthProxyHandler(config, provider, pages.stylesheet);
  const authenticate = requireBearerAuth({
    verifier: provider,
    resourceMetadataUrl: getOAuthProtectedResourceMetadataUrl(config.resourceUrl),
  });
  const mcp = createEzMcpHandler({
    server: config.server,
    setupServer: config.setupServer,
    serverOptions: config.mcp.serverOptions,
    handlerOptions: { maxRequestBodySize: 1024 * 1024, ...config.mcp.handlerOptions },
  });

  async function serveMcp(request: Request): Promise<Response> {
    const origin = request.headers.get("origin");
    if (origin !== null && !config.allowedOrigins.has(origin)) {
      return new Response("Origin not allowed", { status: 403 });
    }

    let response: Response;
    if (request.method === "OPTIONS") {
      response = new Response(null, {
        status: 204,
        headers: {
          "Access-Control-Allow-Methods": "POST, OPTIONS",
          "Access-Control-Allow-Headers": "Authorization, Content-Type, Accept, MCP-Protocol-Version, Mcp-Method, Mcp-Name, Mcp-Session-Id, Last-Event-ID",
        },
      });
    } else {
      const authInfo = await authenticate(request);
      if (authInfo instanceof Response) {
        response = authInfo;
      } else if (request.method !== "POST") {
        response = new Response(null, { status: 405, headers: { Allow: "POST, OPTIONS" } });
      } else {
        response = await mcp.fetch(request, { authInfo });
      }
    }
    if (origin !== null) {
      response.headers.set("Access-Control-Allow-Origin", origin);
      response.headers.set("Access-Control-Expose-Headers", "WWW-Authenticate, MCP-Protocol-Version, Mcp-Session-Id");
      response.headers.append("Vary", "Origin");
    }
    return response;
  }

  return {
    async fetch(request) {
      const url = new URL(request.url);
      const path = url.pathname.replace(/\/$/, "");
      const response = path === config.mcpPath
        ? await serveMcp(request)
        : await oauth(request, url, path) ?? new Response(null, { status: 404 });
      if (!response.headers.has("Cache-Control")) response.headers.set("Cache-Control", "no-store");
      response.headers.set("Referrer-Policy", "no-referrer");
      response.headers.set("X-Content-Type-Options", "nosniff");
      return response;
    },
    close: () => mcp.close(),
  };
}
