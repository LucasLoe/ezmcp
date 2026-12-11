import { serve } from "@hono/node-server";
import { createEzMcp, loadEnvConfig } from "ezmcp";
import { z } from "zod";

const env = loadEnvConfig();

const { fetch } = await createEzMcp({
  ...env,
  appName: env.appName ?? "Consumer App",
  server: { name: "consumer-app-mcp", version: "0.1.0" },
  setupServer(server) {
    server.registerTool(
      "whoami",
      {
        description: "Dummy tool: returns the identity verified from your Keycloak access token.",
        outputSchema: z.object({ subject: z.string(), email: z.string() }),
        annotations: {
          readOnlyHint: true,
          destructiveHint: false,
          idempotentHint: true,
          openWorldHint: false,
        },
      },
      async (ctx) => {
        const authInfo = ctx.http?.authInfo;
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
  },
});

serve({
  fetch,
  hostname: process.env.HOST ?? "127.0.0.1",
  port: Number(process.env.PORT ?? 3000),
  overrideGlobalObjects: false,
}, () => console.log(`Consumer App MCP listening at ${new URL(env.mcpPath, env.publicUrl).href}`));
