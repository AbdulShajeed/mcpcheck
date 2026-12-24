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
- Open [`/rules`](src/app/rules/page.tsx) from the header to browse every rule, its severities, what it flags and how to fix it.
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

## Rules

Every rule, with the severities it can report, is listed on the [`/rules`](src/app/rules/page.tsx)
page. Titles, summaries and fix guidance all come from one shared registry,
`src/lib/rules/metadata.ts`, which the audit cards, the landing page, the
`/rules` page and the Markdown report read from.

| Rule ID | Severities | What it flags | How to fix it |
|---------|------------|---------------|---------------|
| `hardcoded-secret` | High to medium | API keys, tokens and passwords written directly into `env`, `headers`, `args` or URL credentials, instead of a placeholder such as `${ENV_VAR}` | Move the secret to your environment or secret manager and reference it with a `${ENV_VAR}` placeholder |
| `unpinned-package` | High to medium | `npx`, `uvx`, `bunx`, `pnpm dlx` and similar commands that run a package without a fixed version | Pin the package to an exact version, for example `package@1.2.3` |
| `shell-wrapper` | High, medium or low | Servers started through `sh -c`, `bash -c`, `cmd /c` or PowerShell `-Command`, which can hide extra or chained commands | Invoke the server binary directly with `command` and `args` |
| `broad-filesystem` | High to medium | Arguments, mounts or a working directory that expose `/`, a whole drive, a home folder, or sensitive folders such as `~/.ssh`, `~/.aws` or `/etc` | Restrict the path to the specific project folder the server needs |
| `insecure-remote-url` | High, medium or low | Remote endpoints on plain `http://` or `ws://` outside this machine, credentials in the URL, raw public IP addresses, or unusual schemes | Use an `https://` endpoint and keep credentials out of the URL |
| `dangerous-env` | High, medium or low | `NODE_OPTIONS`, `LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, `PYTHONPATH`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, `GIT_SSH_COMMAND`, `PATH` overrides and similar | Remove loader or runtime injection variables unless you know exactly what they load |

Values that are only a placeholder (`${VAR}`, `${env:VAR}`, `$VAR`, `%VAR%` or `{{VAR}}`)
are treated as safe by the secret, URL and environment variable checks. Names
that merely contain KEY, TOKEN or AUTH but hold ordinary settings, such as
`SORT_KEY`, `CACHE_KEY`, `AUTH_TYPE` or `TOKEN_LIMIT`, are not treated as secrets
unless the value matches a known token shape.

## Using the core from code

`src/lib/core.ts` re-exports the parser, rules, rule metadata, audit runner,
config hardener and Markdown report serializer, with no React or Next.js
imports, so you can audit configs from a script or test:

```ts
import {
  auditConfigText,
  hardenConfigText,
  renderMarkdownReport,
} from "./src/lib/core";

const text = await readFile("mcp.json", "utf8");

const audit = auditConfigText(text);
if (!audit.ok) {
  console.error(audit.error);
} else {
  const hardened = hardenConfigText(text);
  const replacements = hardened.ok ? hardened.result.replacements : [];
  console.log(renderMarkdownReport(audit.report, { replacements }));
}
```

`auditConfigText` never throws: it returns `{ ok: false, code, error }` for
invalid JSON or a config without a server map. Findings only contain masked
evidence, and hardened configs only contain placeholder and variable names.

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
