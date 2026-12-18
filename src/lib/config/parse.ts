import { z } from "zod";

/** Which config shape the servers were found in. */
export type ConfigFormat =
  | "mcpServers" // Cursor, Claude Desktop, Windsurf and similar
  | "servers" // VS Code .vscode/mcp.json
  | "mcp.servers"; // VS Code settings.json

export type Transport = "stdio" | "sse" | "http" | "unknown";

/** One MCP server entry, normalized so every format looks the same. */
export interface NormalizedServer {
  name: string;
  transport: Transport;
  /** The declared `type`, lowercased, if the entry had one. */
  declaredType?: string;
  command?: string;
  args: string[];
  env: Record<string, string>;
  /** Working directory for a local server, if set. */
  cwd?: string;
  /** Remote endpoint for sse/http servers. */
  url?: string;
  headers: Record<string, string>;
  /** Other fields on the entry that MCPCheck does not model yet. */
  extra: Record<string, unknown>;
}

export interface NormalizedConfig {
  format: ConfigFormat;
  servers: NormalizedServer[];
  /** Non-fatal issues, such as an entry that is not an object. */
  warnings: string[];
}

export type ParseErrorCode =
  | "empty"
  | "invalid-json"
  | "not-an-object"
  | "no-servers"
  | "servers-not-an-object";

export type ParseResult =
  | { ok: true; config: NormalizedConfig }
  | { ok: false; code: ParseErrorCode; error: string };

const stringOrNumber = z.union([z.string(), z.number(), z.boolean()]);

const serverEntrySchema = z.looseObject({
  type: z.string().optional(),
  command: z.string().optional(),
  args: z.array(stringOrNumber).optional(),
  env: z.record(z.string(), stringOrNumber).optional(),
  cwd: z.string().optional(),
  url: z.string().optional(),
  headers: z.record(z.string(), stringOrNumber).optional(),
});

const KNOWN_KEYS = new Set([
  "type",
  "command",
  "args",
  "env",
  "cwd",
  "url",
  "headers",
]);

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function toStringRecord(
  record: Record<string, string | number | boolean> | undefined,
): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [key, value] of Object.entries(record ?? {})) {
    out[key] = String(value);
  }
  return out;
}

function inferTransport(
  declaredType: string | undefined,
  command: string | undefined,
  url: string | undefined,
): Transport {
  if (declaredType === "stdio") return "stdio";
  if (declaredType === "sse") return "sse";
  if (declaredType === "http" || declaredType === "streamable-http") {
    return "http";
  }
  if (command !== undefined) return "stdio";
  if (url !== undefined) return "http";
  return "unknown";
}

function normalizeServer(
  name: string,
  entry: z.infer<typeof serverEntrySchema>,
): NormalizedServer {
  const declaredType = entry.type?.trim().toLowerCase();
  const extra: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(entry)) {
    if (!KNOWN_KEYS.has(key)) extra[key] = value;
  }
  const server: NormalizedServer = {
    name,
    transport: inferTransport(declaredType, entry.command, entry.url),
    args: (entry.args ?? []).map(String),
    env: toStringRecord(entry.env),
    headers: toStringRecord(entry.headers),
    extra,
  };
  if (declaredType) server.declaredType = declaredType;
  if (entry.command !== undefined) server.command = entry.command;
  if (entry.cwd !== undefined) server.cwd = entry.cwd;
  if (entry.url !== undefined) server.url = entry.url;
  return server;
}

/** Finds the server map and the format it belongs to. */
function findServerMap(
  root: Record<string, unknown>,
): { format: ConfigFormat; map: unknown } | null {
  if ("mcpServers" in root) {
    return { format: "mcpServers", map: root.mcpServers };
  }
  if ("servers" in root) {
    return { format: "servers", map: root.servers };
  }
  if ("mcp.servers" in root) {
    return { format: "mcp.servers", map: root["mcp.servers"] };
  }
  if (isPlainObject(root.mcp) && "servers" in root.mcp) {
    return { format: "mcp.servers", map: root.mcp.servers };
  }
  return null;
}

function describeJsonError(text: string, err: unknown): string {
  const message = err instanceof Error ? err.message : String(err);
  const match = /position (\d+)/.exec(message);
  if (!match) return `The text is not valid JSON: ${message}`;
  const position = Number(match[1]);
  const before = text.slice(0, position);
  const line = before.split("\n").length;
  const column = position - before.lastIndexOf("\n");
  return `The text is not valid JSON (line ${line}, column ${column}): ${message}`;
}

/**
 * Parses an MCP config in the Cursor/Claude Desktop (`mcpServers`), VS Code
 * (`servers`) or VS Code settings (`mcp.servers`) shape and returns one
 * normalized list of servers. Never throws: bad input comes back as an error.
 */
export function parseMcpConfig(text: string): ParseResult {
  const trimmed = text.replace(/^\uFEFF/, "").trim();
  if (trimmed === "") {
    return { ok: false, code: "empty", error: "Paste an MCP config to check." };
  }

  let data: unknown;
  try {
    data = JSON.parse(trimmed);
  } catch (err) {
    return {
      ok: false,
      code: "invalid-json",
      error: describeJsonError(trimmed, err),
    };
  }

  if (!isPlainObject(data)) {
    return {
      ok: false,
      code: "not-an-object",
      error: "An MCP config is a JSON object with a list of servers.",
    };
  }

  const found = findServerMap(data);
  if (!found) {
    return {
      ok: false,
      code: "no-servers",
      error:
        "No servers found. Expected \"mcpServers\" (Cursor, Claude Desktop) or \"servers\" / \"mcp.servers\" (VS Code).",
    };
  }
  if (!isPlainObject(found.map)) {
    return {
      ok: false,
      code: "servers-not-an-object",
      error: `The server list for the ${found.format} format must be a JSON object keyed by server name.`,
    };
  }

  const servers: NormalizedServer[] = [];
  const warnings: string[] = [];
  for (const [name, raw] of Object.entries(found.map)) {
    const parsed = serverEntrySchema.safeParse(raw);
    if (!parsed.success) {
      const issue = parsed.error.issues[0];
      const where = issue?.path.length ? ` (field ${issue.path.join(".")})` : "";
      warnings.push(
        `Server "${name}" was skipped: ${issue?.message ?? "invalid entry"}${where}.`,
      );
      continue;
    }
    servers.push(normalizeServer(name, parsed.data));
  }

  return { ok: true, config: { format: found.format, servers, warnings } };
}
