import { describe, expect, it } from "vitest";
import { EXAMPLE_CONFIGS } from "@/lib/examples/samples";
import { auditConfigText } from "./run";

function audit(config: unknown) {
  const result = auditConfigText(typeof config === "string" ? config : JSON.stringify(config));
  if (!result.ok) throw new Error(result.error);
  return result.report;
}

function rulesOf(config: unknown) {
  return audit(config).findings.map((f) => [f.rule, f.location]);
}

describe("false positives: labelled clean examples", () => {
  const clean = EXAMPLE_CONFIGS.filter((e) => e.kind === "clean");

  it("includes a clean example for Cursor, Claude Desktop and VS Code", () => {
    expect(new Set(clean.map((e) => e.client))).toEqual(new Set(["Cursor", "Claude Desktop", "VS Code"]));
  });

  it.each(clean.map((e) => [e.label, e] as const))("%s has no findings", (_label, example) => {
    const report = audit(example.config);
    expect(report.findings).toEqual([]);
    expect(report.risk).toBe("none");
  });
});

describe("false positives: loopback and local endpoints", () => {
  it.each([
    "http://localhost:3000/mcp",
    "http://127.0.0.1:8080/sse",
    "http://[::1]:9000/mcp",
    "ws://localhost:4000",
    "https://localhost:3000/mcp",
  ])("does not flag %s", (url) => {
    expect(rulesOf({ mcpServers: { local: { url } } })).toEqual([]);
  });
});

describe("false positives: placeholder styles", () => {
  it.each([
    "${API_TOKEN}",
    "${env:API_TOKEN}",
    "${input:api-token}",
    "$API_TOKEN",
    "%API_TOKEN%",
    "{{API_TOKEN}}",
  ])("accepts %s for secrets, URLs and certificate files", (placeholder) => {
    expect(
      rulesOf({
        mcpServers: {
          keyed: { command: "node", args: ["server.js"], env: { API_TOKEN: placeholder, NODE_EXTRA_CA_CERTS: placeholder } },
          remote: { url: placeholder, headers: { Authorization: "Bearer " + placeholder } },
        },
      }),
    ).toEqual([]);
  });
});

describe("false positives: pinned packages and scoped paths", () => {
  it.each([
    ["npx", ["-y", "@modelcontextprotocol/server-filesystem@1.0.2", "/home/dev/projects/demo"]],
    ["uvx", ["mcp-server-git@0.6.2", "--repository", "/home/dev/projects/demo"]],
    ["bunx", ["@modelcontextprotocol/server-memory@0.6.3"]],
    ["pnpm", ["dlx", "some-mcp-server@2.1.0"]],
  ])("does not flag pinned %s", (command, args) => {
    expect(rulesOf({ mcpServers: { s: { command, args } } })).toEqual([]);
  });

  it.each([
    "/home/dev/projects/demo",
    "/Users/dev/Documents/notes",
    "C:\\Users\\dev\\projects\\demo",
    "./data",
    "~/projects/demo/data",
  ])("does not flag the scoped path %s", (path) => {
    expect(rulesOf({ mcpServers: { files: { command: "node", args: ["server.js", path] } } })).toEqual([]);
  });
});

describe("false positives: ordinary settings that look secret-like", () => {
  it("does not flag harmless key, token and auth setting names", () => {
    expect(
      rulesOf({
        servers: {
          db: {
            type: "stdio",
            command: "node",
            args: ["db-server.js"],
            env: {
              PRIMARY_KEY: "id",
              SORT_KEY: "created_at",
              CACHE_KEY: "mcp-cache-v2",
              AUTH_TYPE: "oauth",
              TOKEN_LIMIT: "4096",
              PUBLIC_KEY_PATH: "/home/dev/projects/demo/keys/public.pem",
            },
          },
        },
      }),
    ).toEqual([]);
  });
});

describe("false positives: malformed input does not crash the audit", () => {
  it("audits a config with a malformed file:// path", () => {
    expect(() => audit({ mcpServers: { files: { command: "node", args: ["file:///tmp/100%/notes"] } } })).not.toThrow();
  });

  it("still reports real risks in a mixed config", () => {
    const report = audit({
      mcpServers: {
        clean: { command: "npx", args: ["-y", "server@1.0.0", "/home/dev/projects/demo"], env: { SORT_KEY: "name" } },
        risky: { command: "npx", args: ["-y", "server"], url: "http://mcp.example.com/mcp" },
      },
    });
    expect(report.servers[0].findings).toEqual([]);
    expect(report.servers[1].findings.map((f) => f.rule).sort()).toEqual(["insecure-remote-url", "unpinned-package"]);
  });
});
