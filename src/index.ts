import { createApp } from "./app.js";
import { loadConfig } from "./config.js";
import { connectKeycloak } from "./auth/keycloak.js";
import { logError } from "./errors.js";

try {
  const config = loadConfig();
  const keycloak = await connectKeycloak(config);
  const server = createApp(config, keycloak).listen(config.port, (error) => {
    if (error) {
      logError(`Failed to start MCP server on port ${config.port}`, error);
      process.exitCode = 1;
      return;
    }
    console.log(`Consumer App MCP listening at ${config.resourceUrl.href}`);
  });
  const shutdown = () => server.close(() => process.exit(0));
  process.once("SIGINT", shutdown);
  process.once("SIGTERM", shutdown);
} catch (error) {
  logError("Startup failed", error);
  process.exitCode = 1;
}
