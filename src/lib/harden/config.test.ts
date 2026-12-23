import { describe, expect, it } from "vitest";
import { auditConfigText } from "@/lib/audit/run";
import { EXAMPLE_CONFIGS } from "@/lib/examples/samples";
import {
  buildEnvExample,
  defaultStyleFor,
  formatPlaceholder,
  hardenConfigText,
  toEnvVarName,
} from "./config";

const GITHUB_TOKEN = "ghp_" + "a1B2c3D4e5".repeat(4);
const OPENAI_KEY = "sk-proj-" + "Ab3dEf6hIj9kLm2nOp5qRs8t";
const FIXED_KEY = "Qz8vN2pL5xR7tY1wB4cD6fG9";

function harden(value: unknown, style?: "env-var" | "vscode-env") {
  const result = hardenConfigText(JSON.stringify(value, null, 2), style ? { style } : {});
  if (!result.ok) throw new Error(result.error);
  return result.result;
}

function secretFindings(text: string) {
  const audit = auditConfigText(text);
  if (!audit.ok) throw new Error(audit.error);
  return audit.report.findings.filter((f) => f.rule === "hardcoded-secret");
}

describe("placeholder helpers", () => {
  it("uses ${env:VAR} for VS Code formats and ${VAR} otherwise", () => {
    expect(defaultStyleFor("mcpServers")).toBe("env-var");
    expect(defaultStyleFor("servers")).toBe("vscode-env");
    expect(defaultStyleFor("mcp.servers")).toBe("vscode-env");
    expect(formatPlaceholder("API_KEY", "env-var")).toBe("${API_KEY}");
    expect(formatPlaceholder("API_KEY", "vscode-env")).toBe("${env:API_KEY}");
  });

  it("turns names into upper snake case variable names", () => {
    expect(toEnvVarName("X-Api-Key")).toBe("X_API_KEY");
    expect(toEnvVarName("--api-key")).toBe("API_KEY");
    expect(toEnvVarName("github.token")).toBe("GITHUB_TOKEN");
    expect(toEnvVarName("2fa secret")).toBe("VAR_2FA_SECRET");
    expect(toEnvVarName("--")).toBe("SECRET");
  });

  it("builds an empty .env.example for no variables", () => {
    expect(buildEnvExample([])).toBe("");
  });
});

describe("hardenConfigText formats", () => {
  it("hardens a Cursor/Claude Desktop mcpServers config and keeps env var names", () => {
    const result = harden({
      mcpServers: {
        github: {
          command: "npx",
          args: ["-y", "@modelcontextprotocol/server-github@@0.6.2"],
          env: { GITHUB_PERSONAL_ACCESS_TOKEN: FIXED_KEY, LOG_LEVEL: "debug" },
        },
      },
    });
    const out = JSON.parse(result.json);
    expect(result.format).toBe("mcpServers");
    expect(result.style).toBe("env-var");
    expect(out.mcpServers.github.env).toEqual({
      GITHUB_PERSONAL_ACCESS_TOKEN: "${GITHUB_PERSONAL_ACCESS_TOKEN}",
      LOG_LEVEL: "debug",
    });
    expect(result.envVars).toEqual(["GITHUB_PERSONAL_ACCESS_TOKEN"]);
    expect(result.envExample).toBe(
      "# Fill in these values locally. Do not commit the real .env file.\nGITHUB_PERSONAL_ACCESS_TOKEN=\n",
    );
    expect(result.replacements).toEqual([
      {
        server: "github",
        location: "env.GITHUB_PERSONAL_ACCESS_TOKEN",
        varName: "GITHUB_PERSONAL_ACCESS_TOKEN",
        placeholder: "${GITHUB_PERSONAL_ACCESS_TOKEN}",
      },
    ]);
  });

  it("defaults VS Code servers configs to ${env:VAR} placeholders", () => {
    const result = harden({
      servers: {
        openai: { type: "stdio", command: "node", args: ["s.js"], env: { OPENAI_API_KEY: OPENAI_KEY } },
      },
    });
    expect(result.format).toBe("servers");
    expect(result.style).toBe("vscode-env");
    expect(JSON.parse(result.json).servers.openai.env.OPENAI_API_KEY).toBe("${env:OPENAI_API_KEY}");
  });

  it("hardens the nested mcp.servers shape in VS Code settings", () => {
    const result = harden({
      "editor.fontSize": 14,
      mcp: {
        servers: {
          remote: { type: "http", url: "https://mcp.example.com", headers: { "X-Api-Key": FIXED_KEY } },
        },
        inputs: [],
      },
    });
    const out = JSON.parse(result.json);
    expect(result.format).toBe("mcp.servers");
    expect(out["editor.fontSize"]).toBe(14);
    expect(out.mcp.inputs).toEqual([]);
    expect(out.mcp.servers.remote.headers["X-Api-Key"]).toBe("${env:REMOTE_X_API_KEY}");
  });

  it("hardens the flat \"mcp.servers\" settings key", () => {
    const result = harden({
      "mcp.servers": { db: { command: "node", env: { DB_PASSWORD: "correct-horse-9" } } },
    });
    expect(JSON.parse(result.json)["mcp.servers"].db.env.DB_PASSWORD).toBe("${env:DB_PASSWORD}");
  });

  it("honours an explicit placeholder style override", () => {
    const result = harden(
      { servers: { a: { env: { API_TOKEN: FIXED_KEY } } } },
      "env-var",
    );
    expect(result.style).toBe("env-var");
    expect(JSON.parse(result.json).servers.a.env.API_TOKEN).toBe("${API_TOKEN}");
  });
});

describe("hardenConfigText locations", () => {
  it("keeps Bearer, Basic and Token schemes in headers", () => {
    const result = harden({
      mcpServers: {
        remote: {
          url: "https://mcp.example.com/mcp",
          headers: {
            Authorization: "Bearer " + FIXED_KEY,
            "X-Basic": "Basic dXNlcjpwYXNzd29yZA==",
            "X-Service-Token": "Token " + GITHUB_TOKEN,
          },
        },
      },
    });
    const headers = JSON.parse(result.json).mcpServers.remote.headers;
    expect(headers.Authorization).toBe("Bearer ${REMOTE_AUTHORIZATION}");
    expect(headers["X-Service-Token"]).toBe("Token ${REMOTE_X_SERVICE_TOKEN}");
    expect(result.replacements.map((r) => r.location)).toContain("headers.Authorization");
  });

  it("hardens --flag value, --flag=value and bare token arguments", () => {
    const result = harden({
      mcpServers: {
        tool: {
          command: "node",
          args: ["server.js", "--api-key", FIXED_KEY, "--token=" + OPENAI_KEY, GITHUB_TOKEN, "--port", "8080"],
        },
      },
    });
    expect(JSON.parse(result.json).mcpServers.tool.args).toEqual([
      "server.js",
      "--api-key",
      "${API_KEY}",
      "--token=${TOKEN}",
      "${TOOL_TOKEN}",
      "--port",
      "8080",
    ]);
    expect(result.replacements.map((r) => r.location)).toEqual(["args[2]", "args[3]", "args[4]"]);
  });

  it("hardens passwords in URL userinfo on the url field and in arguments", () => {
    const result = harden({
      mcpServers: {
        remote: { url: "https://admin:hunter2secret@@mcp.example.com/mcp" },
        db: { command: "node", args: ["postgres://app:dbp4ssw0rd@@localhost:5432/app"] },
      },
    });
    const out = JSON.parse(result.json).mcpServers;
    expect(out.remote.url).toBe("https://admin:${REMOTE_PASSWORD}@@mcp.example.com/mcp");
    expect(out.db.args[0]).toBe("postgres://app:${DB_PASSWORD}@@localhost:5432/app");
  });

  it("replaces a known token inside a URL query string", () => {
    const result = harden({
      mcpServers: { remote: { url: "https://mcp.example.com/mcp?access_token=" + GITHUB_TOKEN } },
    });
    expect(JSON.parse(result.json).mcpServers.remote.url).toBe(
      "https://mcp.example.com/mcp?access_token=${REMOTE_TOKEN}",
    );
  });
});

describe("hardenConfigText variable names", () => {
  it("reuses one variable when the same secret appears more than once", () => {
    const result = harden({
      mcpServers: {
        a: { env: { API_KEY: FIXED_KEY } },
        b: { headers: { "X-Api-Key": FIXED_KEY } },
      },
    });
    expect(result.envVars).toEqual(["API_KEY"]);
    expect(result.replacements.map((r) => r.varName)).toEqual(["API_KEY", "API_KEY"]);
  });

  it("disambiguates different secrets that want the same variable name", () => {
    const result = harden({
      mcpServers: {
        a: { env: { API_KEY: "first-secret-1" } },
        b: { env: { API_KEY: "second-secret-2" } },
        c: { env: { API_KEY: "third-secret-33" } },
      },
    });
    const out = JSON.parse(result.json).mcpServers;
    expect(out.a.env.API_KEY).toBe("${API_KEY}");
    expect(out.b.env.API_KEY).toBe("${API_KEY_2}");
    expect(out.c.env.API_KEY).toBe("${API_KEY_3}");
    expect(result.envVars).toEqual(["API_KEY", "API_KEY_2", "API_KEY_3"]);
  });

  it("leaves existing placeholders untouched and does not list them", () => {
    const config = {
      mcpServers: {
        a: {
          env: { API_KEY: "${API_KEY}", OTHER_TOKEN: "${env:OTHER_TOKEN}", AUTH: "Bearer ${AUTH}" },
          headers: { Authorization: "Bearer ${input:token}" },
        },
      },
    };
    const result = harden(config);
    expect(JSON.parse(result.json)).toEqual(config);
    expect(result.replacements).toEqual([]);
    expect(result.envExample).toBe("");
  });

  it("does not touch harmless values such as public keys or plain settings", () => {
    const config = {
      mcpServers: { a: { command: "node", args: ["index.js"], env: { PUBLIC_KEY: "abcdefghi", LOG_LEVEL: "info" } } },
    };
    expect(JSON.parse(harden(config).json)).toEqual(config);
  });
});

describe("hardenConfigText structure and errors", () => {
  it("preserves server order, unknown fields and non-string values", () => {
    const result = harden({
      mcpServers: {
        zeta: { command: "node", timeout: 30, disabled: false, env: { PORT: 8080, API_KEY: FIXED_KEY } },
        alpha: { command: "node", metadata: { owner: "team" } },
      },
      extraTopLevel: ["keep", "me"],
    });
    const out = JSON.parse(result.json);
    expect(Object.keys(out)).toEqual(["mcpServers", "extraTopLevel"]);
    expect(Object.keys(out.mcpServers)).toEqual(["zeta", "alpha"]);
    expect(out.mcpServers.zeta).toMatchObject({ timeout: 30, disabled: false });
    expect(out.mcpServers.zeta.env.PORT).toBe(8080);
    expect(out.mcpServers.alpha.metadata).toEqual({ owner: "team" });
    expect(out.extraTopLevel).toEqual(["keep", "me"]);
    expect(result.json.endsWith("\n")).toBe(true);
    expect(result.json).toContain('\n  "mcpServers"');
  });

  it("leaves server entries the parser skipped untouched", () => {
    const result = harden({
      mcpServers: {
        bad: { command: "node", args: "not-an-array", env: { API_KEY: FIXED_KEY } },
        good: { env: { API_KEY: FIXED_KEY } },
      },
    });
    const out = JSON.parse(result.json).mcpServers;
    expect(out.bad.env.API_KEY).toBe(FIXED_KEY);
    expect(out.good.env.API_KEY).toBe("${API_KEY}");
  });

  it("never includes raw secrets in replacement metadata or the .env.example", () => {
    const result = harden({
      mcpServers: {
        a: { env: { API_KEY: FIXED_KEY }, headers: { Authorization: "Bearer " + OPENAI_KEY } },
      },
    });
    const meta = JSON.stringify(result.replacements) + result.envExample + result.envVars.join(",");
    for (const secret of [FIXED_KEY, OPENAI_KEY]) {
      expect(meta).not.toContain(secret);
      expect(result.json).not.toContain(secret);
    }
  });

  it.each([
    ["", "empty"],
    ["{ not json", "invalid-json"],
    ["[1, 2]", "not-an-object"],
    ['{ "other": {} }', "no-servers"],
    ['{ "mcpServers": [] }', "servers-not-an-object"],
  ])("returns the parser error for %j", (text, code) => {
    const result = hardenConfigText(text);
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.code).toBe(code);
  });
});

describe("round-trip re-audit", () => {
  const risky = {
    mcpServers: {
      github: { command: "npx", args: ["-y", "server-github", "--token", GITHUB_TOKEN], env: { OPENAI_API_KEY: OPENAI_KEY } },
      remote: {
        url: "https://svc:p4ssw0rdx@@mcp.example.com/mcp",
        headers: { Authorization: "Bearer " + FIXED_KEY, "X-Api-Key": "Kx9mP4qR7tW2yB5nC8vF3jL6" },
      },
    },
  };

  it("drops hardcoded-secret findings to zero for a multi-server config", () => {
    const before = secretFindings(JSON.stringify(risky));
    expect(before.length).toBeGreaterThanOrEqual(4);
    const result = harden(risky);
    expect(secretFindings(result.json)).toEqual([]);
  });

  it("drops hardcoded-secret findings to zero with VS Code placeholders", () => {
    const result = harden({ servers: risky.mcpServers }, "vscode-env");
    expect(result.json).toContain("${env:");
    expect(secretFindings(result.json)).toEqual([]);
  });

  it("drops hardcoded-secret findings to zero for every labelled example", () => {
    for (const example of EXAMPLE_CONFIGS) {
      const result = hardenConfigText(example.config);
      expect(result.ok, example.id).toBe(true);
      if (result.ok) expect(secretFindings(result.result.json), example.id).toEqual([]);
    }
  });

  it("is idempotent: hardening an already hardened config changes nothing", () => {
    const once = harden(risky);
    const twice = hardenConfigText(once.json);
    expect(twice.ok && twice.result.json).toBe(once.json);
    expect(twice.ok && twice.result.replacements).toEqual([]);
  });
});
