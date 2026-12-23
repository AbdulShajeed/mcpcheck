import {
  parseMcpConfig,
  type ConfigFormat,
  type ParseErrorCode,
} from "@/lib/config/parse";
import {
  describeSecret,
  findKnownToken,
  SECRET_FLAGS,
  splitScheme,
} from "@/lib/rules/secrets";

/** Placeholder syntax for the cleaned-up config. */
export type PlaceholderStyle = "env-var" | "vscode-env";

/** One secret that was swapped for a placeholder. Never contains the secret. */
export interface HardenedReplacement {
  server: string;
  /** Where it was, for example env.API_KEY, headers.Authorization, args[2] or url. */
  location: string;
  /** Environment variable name the placeholder refers to. */
  varName: string;
  /** The placeholder written into the config, for example ${API_KEY}. */
  placeholder: string;
}

export interface HardenOptions {
  /** Placeholder syntax. Defaults to ${env:VAR} for VS Code formats and ${VAR} otherwise. */
  style?: PlaceholderStyle;
}

export interface HardenedConfig {
  format: ConfigFormat;
  style: PlaceholderStyle;
  /** The cleaned-up config, pretty-printed with two-space indentation. */
  json: string;
  replacements: HardenedReplacement[];
  /** Distinct variable names, in the order they were first used. */
  envVars: string[];
  /** A .env.example snippet listing envVars, with empty values. */
  envExample: string;
}

export type HardenResult =
  | { ok: true; result: HardenedConfig }
  | { ok: false; code: ParseErrorCode; error: string };

type Json = Record<string, unknown>;

function isPlainObject(value: unknown): value is Json {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Finds the server map in the original JSON, matching the parser's format rules. */
function findServerMap(root: Json): { format: ConfigFormat; map: Json } | null {
  if (isPlainObject(root.mcpServers)) return { format: "mcpServers", map: root.mcpServers };
  if (isPlainObject(root.servers)) return { format: "servers", map: root.servers };
  if (isPlainObject(root["mcp.servers"])) {
    return { format: "mcp.servers", map: root["mcp.servers"] };
  }
  if (isPlainObject(root.mcp) && isPlainObject(root.mcp.servers)) {
    return { format: "mcp.servers", map: root.mcp.servers };
  }
  return null;
}

export function defaultStyleFor(format: ConfigFormat): PlaceholderStyle {
  return format === "mcpServers" ? "env-var" : "vscode-env";
}

export function formatPlaceholder(varName: string, style: PlaceholderStyle): string {
  return style === "vscode-env" ? "${env:" + varName + "}" : "${" + varName + "}";
}

/** Turns a server, env, header or flag name into an upper snake case variable name. */
export function toEnvVarName(raw: string): string {
  let name = raw
    .replace(/^--?/, "")
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/[^A-Za-z0-9]+/g, "_")
    .replace(/^_+|_+$/g, "")
    .toUpperCase();
  if (name === "") name = "SECRET";
  if (/^[0-9]/.test(name)) name = "VAR_" + name;
  return name;
}

const URL_USERINFO = /^([a-z][a-z0-9+.-]*:\/\/)([^:/@\s]+):([^@\s]+)@/i;

class VarRegistry {
  private readonly bySecret = new Map<string, string>();
  private readonly used = new Set<string>();
  readonly order: string[] = [];

  /** Reuses the variable for an identical secret, and disambiguates different secrets that want the same name. */
  nameFor(secret: string, preferred: string): string {
    const existing = this.bySecret.get(secret);
    if (existing) return existing;
    let name = preferred;
    let n = 2;
    while (this.used.has(name)) name = preferred + "_" + n++;
    this.used.add(name);
    this.bySecret.set(secret, name);
    this.order.push(name);
    return name;
  }
}

interface Ctx {
  server: string;
  style: PlaceholderStyle;
  vars: VarRegistry;
  replacements: HardenedReplacement[];
}

function record(ctx: Ctx, location: string, varName: string): string {
  const placeholder = formatPlaceholder(varName, ctx.style);
  ctx.replacements.push({ server: ctx.server, location, varName, placeholder });
  return placeholder;
}

/** Replaces a known token shape inside a larger string, such as a token in a URL query. */
function replaceKnownTokens(ctx: Ctx, location: string, value: string, hint: string): string {
  let out = value;
  for (let guard = 0; guard < 20; guard++) {
    const known = findKnownToken(out);
    if (!known) break;
    const m = known.pattern.exec(out);
    if (!m) break;
    const token = m[0];
    // Leave tokens that are already inside a placeholder alone.
    const varName = ctx.vars.nameFor(token, hint);
    out = out.slice(0, m.index) + record(ctx, location, varName) + out.slice(m.index + token.length);
  }
  return out;
}

/** Hardens a URL's user:password part and any known token inside it. */
function hardenUrl(ctx: Ctx, location: string, url: string, hint: string): string {
  let out = url;
  const creds = URL_USERINFO.exec(out);
  if (creds) {
    const password = creds[3];
    if (describeSecret({ location, name: "password", value: password })) {
      const varName = ctx.vars.nameFor(password, hint + "_PASSWORD");
      const placeholder = record(ctx, location, varName);
      out = creds[1] + creds[2] + ":" + placeholder + "@" + out.slice(creds[0].length);
    }
  }
  return replaceKnownTokens(ctx, location, out, hint + "_TOKEN");
}

/**
 * Hardens one named value (an env var, a header, or a flag value).
 * Keeps a Bearer/Basic/Token scheme in front of the placeholder.
 */
function hardenNamedValue(
  ctx: Ctx,
  location: string,
  name: string,
  value: string,
  preferred: string,
): string {
  const { scheme } = splitScheme(value);
  const verdict = describeSecret({ location, name, value, scheme });
  if (verdict) {
    const varName = ctx.vars.nameFor(verdict.value, preferred);
    const placeholder = record(ctx, location, varName);
    return scheme ? scheme + " " + placeholder : placeholder;
  }
  return replaceKnownTokens(ctx, location, value, preferred);
}

function hardenArgs(ctx: Ctx, args: unknown[]): unknown[] {
  const out = [...args];
  for (let i = 0; i < out.length; i++) {
    const arg = out[i];
    if (typeof arg !== "string") continue;
    const location = "args[" + i + "]";

    const eq = /^(--?[\w-]+|[A-Z][A-Z0-9_]+)=(.*)$/.exec(arg);
    if (eq) {
      const flag = eq[1];
      const preferred = toEnvVarName(flag);
      out[i] = flag + "=" + hardenNamedValue(ctx, location, flag.replace(/^--?/, ""), eq[2], preferred);
      continue;
    }
    if (SECRET_FLAGS.test(arg) && i + 1 < out.length && typeof out[i + 1] === "string") {
      const next = out[i + 1] as string;
      const nextLocation = "args[" + (i + 1) + "]";
      out[i + 1] = hardenNamedValue(ctx, nextLocation, arg.replace(/^--?/, ""), next, toEnvVarName(arg));
      i++;
      continue;
    }
    if (URL_USERINFO.test(arg)) {
      out[i] = hardenUrl(ctx, location, arg, toEnvVarName(ctx.server));
      continue;
    }
    // A bare token: only replace when the whole argument is a known token shape.
    // Only when the argument itself is a known token; other bare values are
    // left alone so the output matches what the secrets rule flags.
    if (findKnownToken(arg.trim())) {
      out[i] = replaceKnownTokens(ctx, location, arg, toEnvVarName(ctx.server) + "_TOKEN");
    }
  }
  return out;
}

function hardenRecord(
  ctx: Ctx,
  field: "env" | "headers",
  record_: Json,
): Json {
  const out: Json = {};
  for (const [name, value] of Object.entries(record_)) {
    if (typeof value !== "string") {
      out[name] = value;
      continue;
    }
    const location = field + "." + name;
    const preferred =
      field === "env" ? toEnvVarName(name) : toEnvVarName(ctx.server) + "_" + toEnvVarName(name);
    out[name] = hardenNamedValue(ctx, location, name, value, preferred);
  }
  return out;
}

function hardenServer(ctx: Ctx, entry: Json): Json {
  const out: Json = { ...entry };
  if (isPlainObject(entry.env)) out.env = hardenRecord(ctx, "env", entry.env);
  if (isPlainObject(entry.headers)) out.headers = hardenRecord(ctx, "headers", entry.headers);
  if (Array.isArray(entry.args)) out.args = hardenArgs(ctx, entry.args);
  if (typeof entry.url === "string") {
    out.url = hardenUrl(ctx, "url", entry.url, toEnvVarName(ctx.server));
  }
  return out;
}

/** Builds the .env.example snippet for a list of variable names. */
export function buildEnvExample(envVars: readonly string[]): string {
  if (envVars.length === 0) return "";
  return (
    "# Fill in these values locally. Do not commit the real .env file.\n" +
    envVars.map((name) => name + "=").join("\n") +
    "\n"
  );
}

/**
 * Returns a copy of an MCP config with hardcoded secrets replaced by
 * ${ENV_VAR} (or ${env:VAR}) placeholders. Format, server order and unknown
 * fields are preserved. The result lists variable names and locations only,
 * never the secrets. Never throws: bad input comes back as an error.
 */
export function hardenConfigText(text: string, options: HardenOptions = {}): HardenResult {
  const parsed = parseMcpConfig(text);
  if (!parsed.ok) return parsed;

  const root = JSON.parse(text.replace(/^\uFEFF/, "").trim()) as Json;
  const found = findServerMap(root);
  if (!found) {
    return { ok: false, code: "no-servers", error: "No servers found." };
  }

  // Only harden entries the parser accepted, so skipped entries stay untouched.
  const accepted = new Set(parsed.config.servers.map((s) => s.name));
  const style = options.style ?? defaultStyleFor(found.format);
  const vars = new VarRegistry();
  const replacements: HardenedReplacement[] = [];

  const servers: Json = {};
  for (const [name, entry] of Object.entries(found.map)) {
    if (isPlainObject(entry) && accepted.has(name)) {
      servers[name] = hardenServer({ server: name, style, vars, replacements }, entry);
    } else {
      servers[name] = entry;
    }
  }

  const copy = structuredClone(root);
  if (found.format === "mcpServers") copy.mcpServers = servers;
  else if (found.format === "servers") copy.servers = servers;
  else if ("mcp.servers" in copy) copy["mcp.servers"] = servers;
  else (copy.mcp as Json).servers = servers;

  return {
    ok: true,
    result: {
      format: found.format,
      style,
      json: JSON.stringify(copy, null, 2) + "\n",
      replacements,
      envVars: [...vars.order],
      envExample: buildEnvExample(vars.order),
    },
  };
}
