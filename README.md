# MCPCheck

MCPCheck is a browser-only security auditor for MCP server configs. You paste a
config (for example `mcp.json`, `.cursor/mcp.json`, `claude_desktop_config.json`
or `.vscode/mcp.json`) and it explains, server by server, what looks risky.

Everything runs in your browser. Configs are never uploaded or stored on a
server, and MCPCheck never starts or connects to an MCP server.

## Workbench (`/check`)

Open `/check` to audit configs interactively in your browser:

- Paste raw JSON, upload a `.json` file, or drag and drop a config file.
- Load labelled risky and clean examples for Cursor, Claude Desktop, and VS Code.
- View the detected config format, server count, overall risk badge, and severity
  filter pills (`All`, `High`, `Medium`, `Low`).
- Inspect per-server audit cards with finding locations, masked evidence, and
  suggested fixes.
- Generate a hardened copy of the config where hardcoded secrets in `env`,
  `headers`, `args` and URL credentials are replaced by `${ENV_VAR}`
  placeholders, or `${env:VAR}` for VS Code. Switch between the two placeholder
  styles, copy or download the hardened `.json`, and copy an `.env.example`
  list of the variable names to fill in locally.
- Preview, copy or download a Markdown audit report with the overall risk,
  severity counts, warnings, per-server findings with masked evidence, and the
  suggested environment variable names.

Hardening and report export also run entirely in your browser. The hardened
config and the report only contain placeholder and variable names, never the
original secret values.

## What it checks

| Check | What it flags | Status |
|-------|---------------|--------|
| Hardcoded secrets | API keys, tokens and passwords written directly into `env`, `headers` or `args`, instead of a `${ENV_VAR}` placeholder | Done |
| Unpinned package runners | `npx`, `uvx`, `bunx`, `pnpm dlx` and similar commands that run a package without a fixed version | Done |
| Shell wrappers | Servers started through `sh -c`, `bash -c` or `cmd /c` | Done |
| Broad filesystem access | Filesystem servers pointed at `/` or a home folder | Done |
| Plain HTTP remote servers | Remote servers reached over `http://` | Done |
| Dangerous environment variables | `NODE_OPTIONS`, `LD_PRELOAD` and similar | Done |

## Config formats

- **Cursor** and **Claude Desktop**: servers under `mcpServers`.
- **VS Code**: servers under `servers` in `.vscode/mcp.json`, or under
  `mcp.servers` in settings.

The parser turns each of these into one normalized list of servers, so every
check works the same way whichever format you paste.

## Development

```bash
npm ci
npm run dev        # http://localhost:3000
npm run lint
npm run typecheck
npm test
npm run build
```

CI runs the same lint, typecheck, test and build steps on every push and pull
request.

## Stack

Next.js 16, React 19, TypeScript, Tailwind CSS 4, Zod and Vitest. There is no
backend.
