import { describe, expect, it } from "vitest";
import { parseMcpConfig, type NormalizedServer } from "@/lib/config/parse";
import { detectUnpinnedPackages } from "./unpinned";

function server(command: string, args: string[] = [], extra: Record<string, unknown> = {}): NormalizedServer {
  const result = parseMcpConfig(JSON.stringify({ mcpServers: { s: { command, args, ...extra } } }));
  if (!result.ok) throw new Error(result.error);
  return result.config.servers[0];
}

function findings(command: string, args: string[] = []) {
  return detectUnpinnedPackages(server(command, args));
}

describe("unpinned package runners", () => {
  it.each([
    ["npx", ["-y", "@modelcontextprotocol/server-filesystem", "/tmp"]],
    ["npx", ["@modelcontextprotocol/server-memory"]],
    ["npx", ["--yes", "some-mcp-server"]],
    ["bunx", ["some-mcp-server"]],
    ["bun", ["x", "some-mcp-server"]],
    ["npm", ["exec", "-y", "--", "some-mcp-server"]],
    ["pnpm", ["dlx", "some-mcp-server"]],
    ["yarn", ["dlx", "some-mcp-server"]],
    ["uvx", ["mcp-server-git", "--repository", "."]],
    ["uv", ["tool", "run", "mcp-server-fetch"]],
    ["pipx", ["run", "mcp-server-time"]],
  ])("flags %s %j with no version", (command, args) => {
    const result = findings(command, args);
    expect(result).toHaveLength(1);
    expect(result[0]).toMatchObject({ rule: "unpinned-package", severity: "high", server: "s" });
    expect(result[0].message).toContain("no version");
  });

  it("points at the argument that names the package", () => {
    expect(findings("npx", ["-y", "some-mcp-server"])[0].location).toBe("args[1]");
    expect(findings("uvx", ["mcp-server-git"])[0].location).toBe("args[0]");
  });

  it("recognizes runners given as a full path or a Windows .cmd shim", () => {
    expect(findings("/usr/local/bin/npx", ["-y", "some-mcp-server"])).toHaveLength(1);
    expect(findings("C:\\Program Files\\nodejs\\npx.cmd", ["some-mcp-server"])).toHaveLength(1);
    expect(findings("NPX", ["some-mcp-server"])).toHaveLength(1);
  });

  it("reads the package from --package and --from", () => {
    expect(findings("npx", ["-y", "--package", "some-mcp-server", "mcp-bin"])).toHaveLength(1);
    expect(findings("npx", ["--package=some-mcp-server", "mcp-bin"])).toHaveLength(1);
    expect(findings("uvx", ["--from", "mcp-server-git", "mcp-server-git"])).toHaveLength(1);
  });

  it("flags moving tags such as @latest at high severity", () => {
    const result = findings("npx", ["-y", "some-mcp-server@latest"]);
    expect(result).toHaveLength(1);
    expect(result[0].severity).toBe("high");
    expect(result[0].message).toContain("latest");
  });

  it("flags version ranges at medium severity", () => {
    for (const spec of ["some-mcp-server@^1.2.0", "some-mcp-server@~1.2", "some-mcp-server@1", "@scope/server@>=2"]) {
      const result = findings("npx", ["-y", spec]);
      expect(result, spec).toHaveLength(1);
      expect(result[0].severity, spec).toBe("medium");
    }
    expect(findings("uvx", ["mcp-server-git>=0.5"])[0].severity).toBe("medium");
  });

  it("flags a git install without a fixed commit", () => {
    expect(findings("npx", ["github:example/some-mcp-server"])).toHaveLength(1);
    expect(findings("npx", ["github:example/some-mcp-server#main"])[0].severity).toBe("medium");
  });
});

describe("pinned and non-runner commands are safe", () => {
  it.each([
    ["npx", ["-y", "@modelcontextprotocol/server-filesystem@2025.3.28", "/tmp"]],
    ["npx", ["-y", "some-mcp-server@1.2.3"]],
    ["npx", ["some-mcp-server@1.2.3-beta.1"]],
    ["npx", ["@scope/server@0.4.1"]],
    ["bunx", ["some-mcp-server@2.0.0"]],
    ["npm", ["exec", "--yes", "--", "some-mcp-server@3.1.4"]],
    ["pnpm", ["dlx", "@scope/server@1.0.0"]],
    ["yarn", ["dlx", "some-mcp-server@1.0.0"]],
    ["npx", ["--package=some-mcp-server@1.0.0", "mcp-bin"]],
    ["npx", ["./local-server"]],
    ["npx", ["github:example/some-mcp-server#0123456789abcdef0123456789abcdef01234567"]],
    ["uvx", ["mcp-server-git==2025.1.14", "--repository", "."]],
    ["uvx", ["mcp-server-git@0.6.2"]],
    ["uv", ["tool", "run", "mcp-server-fetch==1.0.0"]],
    ["pipx", ["run", "mcp-server-time===0.6.2"]],
    ["uvx", ["--from", "mcp-server-git==0.6.2", "mcp-server-git"]],
  ])("does not flag %s %j", (command, args) => {
    expect(findings(command, args)).toEqual([]);
  });

  it("ignores commands that do not fetch a package", () => {
    expect(findings("node", ["server.js"])).toEqual([]);
    expect(findings("python", ["-m", "mcp_server"])).toEqual([]);
    expect(findings("docker", ["run", "-i", "--rm", "mcp/fetch"])).toEqual([]);
    expect(findings("uv", ["run", "server.py"])).toEqual([]);
  });

  it("ignores remote servers with no command", () => {
    const result = parseMcpConfig(JSON.stringify({ servers: { r: { type: "http", url: "https://mcp.example.com" } } }));
    if (!result.ok) throw new Error(result.error);
    expect(detectUnpinnedPackages(result.config.servers[0])).toEqual([]);
  });

  it("does not crash when a runner has no package argument", () => {
    expect(findings("npx", ["-y"])).toEqual([]);
    expect(findings("npx", [])).toEqual([]);
  });
});
