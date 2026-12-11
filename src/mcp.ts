import {
  createMcpHandler,
  McpServer,
  type CreateMcpHandlerOptions,
  type McpHttpHandler,
  type McpRequestContext,
  type ServerOptions,
} from "@modelcontextprotocol/server";

export interface McpHandlerConfig {
  server: { name: string; version: string };
  serverOptions?: ServerOptions;
  setupServer: (server: McpServer, ctx: McpRequestContext) => void | Promise<void>;
  handlerOptions?: CreateMcpHandlerOptions;
}

export function createEzMcpHandler(config: McpHandlerConfig): McpHttpHandler {
  return createMcpHandler(async (ctx) => {
    const server = new McpServer(config.server, config.serverOptions);
    await config.setupServer(server, ctx);
    return server;
  }, config.handlerOptions);
}
