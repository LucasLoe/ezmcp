# Consumer App Example (`ezmcp` — MCP v2)

Minimal example **MCP v2** (2026-07-28 + legacy 2025 fallback) server powered by the root [`ezmcp`](../../) package. Exposes one tool, `whoami`, which reads `ctx.http?.authInfo` and returns the authenticated Keycloak user's `subject` and `email`.

## Run

First build the root `ezmcp` package, then install and run this example:

```sh
# From repository root
npm install
npm run build

# From examples/consumer-app
cd examples/consumer-app
npm install
cp .env.example .env
# Edit .env with your Keycloak settings
npm run dev
```

Connect your MCP client to **`http://localhost:3000/mcp`** (or `<MCP_PUBLIC_URL>/mcp`), complete the OAuth login + consent page, and call `whoami`.

The example runs the core's Fetch handler with a Node HTTP adapter. Set `HOST` and `PORT` to change the example's bind address; it defaults to `127.0.0.1:3000`.

For compiled execution:

```sh
npm run typecheck
npm run build
npm start
```

Set `MCP_UI_DIR=./branding` in `.env` to use the custom consent card templates in [`branding/`](branding/).
