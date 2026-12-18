import { describe, expect, it } from "vitest";
import { parseMcpConfig } from "./parse";

function ok(text: string) {
  const result = parseMcpConfig(text);
  if (!result.ok) throw new Error(`expected ok, got ${result.code}: ${result.error}`);
  return result.config;
}

function fail(text: string) {
  const result = parseMcpConfig(text);
  if (result.ok) throw new Error("expected an error");
  return result;
}

describe("config formats", () => {
  it("reads the Cursor / Claude Desktop mcpServers shape", () => {
    const config = ok(
      JSON.stringify({
        mcpServers: {
          files: {
            command: "npx",
            args: ["-y", "@modelcontextprotocol/server-filesystem", "/tmp/project"],
            env: { LOG_LEVEL: "info" },
          },
        },
      }),
    );
    expect(config.format).toBe("mcpServers");
    expect(config.servers).toHaveLength(1);
    expect(config.servers[0]).toMatchObject({
      name: "files",
      transport: "stdio",
      command: "npx",
      args: ["-y", "@modelcontextprotocol/server-filesystem", "/tmp/project"],
      env: { LOG_LEVEL: "info" },
      headers: {},
    });
  });

  it("reads the VS Code servers shape from .vscode/mcp.json", () => {
    const config = ok(
      JSON.stringify({
        inputs: [],
        servers: {
          local: { type: "stdio", command: "node", args: ["server.js"] },
        },
      }),
    );
    expect(config.format).toBe("servers");
    expect(config.servers[0]).toMatchObject({
      name: "local",
      transport: "stdio",
      declaredType: "stdio",
      command: "node",
    });
  });

  it("reads VS Code settings with a nested mcp.servers object", () => {
    const config = ok(
      JSON.stringify({
        "editor.fontSize": 14,
        mcp: { servers: { remote: { type: "http", url: "https://mcp.example.com/mcp" } } },
      }),
    );
    expect(config.format).toBe("mcp.servers");
    expect(config.servers[0]).toMatchObject({
      name: "remote",
      transport: "http",
      url: "https://mcp.example.com/mcp",
    });
  });

  it("reads VS Code settings with a flat \"mcp.servers\" key", () => {
    const config = ok(
      JSON.stringify({
        "mcp.servers": { remote: { type: "sse", url: "https://mcp.example.com/sse" } },
      }),
    );
    expect(config.format).toBe("mcp.servers");
    expect(config.servers[0].transport).toBe("sse");
  });

  it("normalizes the same server the same way in every format", () => {
    const entry = {
      command: "uvx",
      args: ["mcp-server-git", "--repository", "."],
      env: { TOKEN: "${env:GIT_TOKEN}" },
    };
    const a = ok(JSON.stringify({ mcpServers: { git: entry } }));
    const b = ok(JSON.stringify({ servers: { git: entry } }));
    const c = ok(JSON.stringify({ mcp: { servers: { git: entry } } }));
    expect(a.servers).toEqual(b.servers);
    expect(b.servers).toEqual(c.servers);
  });

  it("prefers mcpServers when a config also has servers", () => {
    const config = ok(
      JSON.stringify({ mcpServers: { a: { command: "a" } }, servers: { b: { command: "b" } } }),
    );
    expect(config.format).toBe("mcpServers");
    expect(config.servers.map((s) => s.name)).toEqual(["a"]);
  });
});

describe("normalization", () => {
  it("infers the transport when no type is declared", () => {
    const config = ok(
      JSON.stringify({
        mcpServers: {
          local: { command: "python", args: ["-m", "server"] },
          remote: { url: "https://mcp.example.com/mcp" },
          odd: { note: "nothing to run" },
        },
      }),
    );
    expect(config.servers.map((s) => s.transport)).toEqual(["stdio", "http", "unknown"]);
  });

  it("turns numeric and boolean env and arg values into strings", () => {
    const config = ok(
      JSON.stringify({
        mcpServers: {
          s: { command: "node", args: ["server.js", 8080], env: { PORT: 3000, DEBUG: true } },
        },
      }),
    );
    expect(config.servers[0].args).toEqual(["server.js", "8080"]);
    expect(config.servers[0].env).toEqual({ PORT: "3000", DEBUG: "true" });
  });

  it("keeps headers on remote servers and unknown fields in extra", () => {
    const config = ok(
      JSON.stringify({
        servers: {
          api: {
            type: "http",
            url: "https://api.example.com/mcp",
            headers: { Authorization: "Bearer ${input:token}" },
            gallery: true,
          },
        },
      }),
    );
    expect(config.servers[0].headers).toEqual({ Authorization: "Bearer ${input:token}" });
    expect(config.servers[0].extra).toEqual({ gallery: true });
  });

  it("keeps server order and returns an empty list for an empty server map", () => {
    const config = ok(
      JSON.stringify({ mcpServers: { b: { command: "b" }, a: { command: "a" } } }),
    );
    expect(config.servers.map((s) => s.name)).toEqual(["b", "a"]);
    expect(ok(JSON.stringify({ mcpServers: {} })).servers).toEqual([]);
  });

  it("accepts a leading byte-order mark and surrounding whitespace", () => {
    const config = ok('\uFEFF\n  {"mcpServers": {"a": {"command": "a"}}}  \n');
    expect(config.servers).toHaveLength(1);
  });
});

describe("malformed input", () => {
  it("reports empty input", () => {
    expect(fail("   \n ").code).toBe("empty");
  });

  it("reports invalid JSON with the line and column", () => {
    const result = fail('{\n  "mcpServers": {\n    "a": {,}\n  }\n}');
    expect(result.code).toBe("invalid-json");
    expect(result.error).toMatch(/line 3/);
  });

  it("reports truncated JSON", () => {
    expect(fail('{"mcpServers": {"a": ').code).toBe("invalid-json");
  });

  it("rejects JSON that is not an object", () => {
    expect(fail("[]").code).toBe("not-an-object");
    expect(fail('"mcpServers"').code).toBe("not-an-object");
    expect(fail("null").code).toBe("not-an-object");
  });

  it("reports a config with no recognized server list", () => {
    const result = fail(JSON.stringify({ tools: {} }));
    expect(result.code).toBe("no-servers");
    expect(result.error).toContain("mcpServers");
  });

  it("rejects a server list that is an array or a string", () => {
    expect(fail(JSON.stringify({ mcpServers: [] })).code).toBe("servers-not-an-object");
    expect(fail(JSON.stringify({ servers: "none" })).code).toBe("servers-not-an-object");
  });

  it("skips an invalid server entry with a warning and keeps the valid ones", () => {
    const config = ok(
      JSON.stringify({
        mcpServers: {
          good: { command: "node" },
          text: "npx something",
          badArgs: { command: "node", args: "server.js" },
        },
      }),
    );
    expect(config.servers.map((s) => s.name)).toEqual(["good"]);
    expect(config.warnings).toHaveLength(2);
    expect(config.warnings[0]).toContain('"text"');
    expect(config.warnings[1]).toContain("args");
  });

  it("never throws on arbitrary text", () => {
    for (const text of ["{", "}", "undefined", "{'a': 1}", "/* c */ {}"]) {
      expect(() => parseMcpConfig(text)).not.toThrow();
      expect(parseMcpConfig(text).ok).toBe(false);
    }
  });
});
