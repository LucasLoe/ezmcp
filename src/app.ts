import express, { type ErrorRequestHandler } from "express";
import {
	mcpAuthRouter,
	getOAuthProtectedResourceMetadataUrl,
} from "@modelcontextprotocol/sdk/server/auth/router.js";
import { requireBearerAuth } from "@modelcontextprotocol/sdk/server/auth/middleware/bearerAuth.js";
import type { Config } from "./config.js";
import { consentStylesPath, createConsentPages } from "./auth/consent.js";
import { OIDC_SCOPES, type Keycloak } from "./auth/keycloak.js";
import { KeycloakOAuthProvider } from "./auth/provider.js";
import { handleMcpRequest } from "./mcp.js";
import { logError } from "./errors.js";

export function createApp(config: Config, keycloak: Keycloak, now: () => number = Date.now) {
	const app = express();

	const pages = createConsentPages(config);
	const provider = new KeycloakOAuthProvider(config, keycloak, now, pages);

	app.disable("x-powered-by");

	app.use((_req, res, next) => {
		res.set({
			"Cache-Control": "no-store",
			"Referrer-Policy": "no-referrer",
			"X-Content-Type-Options": "nosniff",
		});
		next();
	});

	app.use(
		mcpAuthRouter({
			provider,
			issuerUrl: config.publicUrl,
			resourceServerUrl: config.resourceUrl,
			scopesSupported: OIDC_SCOPES,
			resourceName: config.appName ?? "Consumer App MCP",
			authorizationOptions: { rateLimit: false },
			clientRegistrationOptions: { rateLimit: false },
			tokenOptions: { rateLimit: false },
		}),
	);

	app.post("/consent", express.urlencoded({ extended: false, limit: "8kb" }), (req, res) =>
		provider.consent(req, res),
	);

	const { stylesheet } = pages;
	if (stylesheet !== undefined) {
		app.get(consentStylesPath, (_req, res) => {
			res.type("css").send(stylesheet);
		});
	}

	app.get("/callback", (req, res) => provider.callback(req, res));

	app.use(
		"/mcp",
		(req, res, next) => {
			const origin = req.get("origin");
			if (origin && origin !== config.publicUrl.origin) {
				res.status(403).send("Origin not allowed");
				return;
			}
			next();
		},
		requireBearerAuth({
			verifier: provider,
			resourceMetadataUrl: getOAuthProtectedResourceMetadataUrl(config.resourceUrl),
		}),
	);

	app.post("/mcp", express.json({ limit: "1mb" }), handleMcpRequest);

	app.all("/mcp", (_req, res) => {
		res.set("Allow", "POST").status(405).end();
	});

	const errorHandler: ErrorRequestHandler = (error: unknown, _req, res, next) => {
		if (res.headersSent) {
			next(error);
			return;
		}
		if (error instanceof SyntaxError && "body" in error) {
			res.status(400).json({ error: "invalid_request" });
			return;
		}
		logError("Request failed", error);
		res.status(500).json({ error: "server_error" });
	};

	app.use(errorHandler);

	return app;
}
