import type { Request, Response } from "express";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { z } from "zod";

export async function handleMcpRequest(req: Request, res: Response): Promise<void> {
	const server = new McpServer({ name: "consumer-app-mcp", version: "0.1.0" });

	server.registerTool(
		"whoami",
		{
			description: "Dummy tool: returns the identity verified from your Keycloak access token.",
			inputSchema: {},
			outputSchema: { subject: z.string(), email: z.string() },
			annotations: {
				readOnlyHint: true,
				destructiveHint: false,
				idempotentHint: true,
				openWorldHint: false,
			},
		},
		async (_input, { authInfo }) => {
			const identity = {
				subject: z.string().parse(authInfo?.extra?.subject),
				email: z.string().parse(authInfo?.extra?.email),
			};
			// authInfo.token is the original, verified Keycloak access token.
			// Future Consumer App tools can obtain a Portal Token here; never return credentials to the model.
			return {
				content: [{ type: "text", text: JSON.stringify(identity) }],
				structuredContent: identity,
			};
		},
	);

	const transport = new StreamableHTTPServerTransport({
		sessionIdGenerator: undefined,
		enableJsonResponse: true,
	});
	res.on("close", () => {
		void server.close();
	});
	try {
		await server.connect(transport);
		await transport.handleRequest(req, res, req.body);
	} catch (error) {
		await server.close();
		throw error;
	}
}
