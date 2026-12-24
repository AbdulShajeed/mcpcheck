import { describe, expect, it } from "vitest";
import { parseMcpConfig, type NormalizedServer } from "@/lib/config/parse";
import { detectInsecureRemoteUrls, isLocalHost, isPublicIp } from "./remote-url";

function server(entry: Record<string, unknown>): NormalizedServer {
  const result = parseMcpConfig(JSON.stringify({ mcpServers: { s: entry } }));
  if (!result.ok) throw new Error(result.error);
  return result.config.servers[0];
}

function findings(entry: Record<string, unknown>) {
  return detectInsecureRemoteUrls(server(entry));
}

describe("plain HTTP remote servers", () => {
  it.each(["http://mcp.example.com/sse", "http://mcp.example.com:8080/mcp", "HTTP://MCP.EXAMPLE.COM/sse"])(
    "flags %j at medium severity",
    (url) => {
      const result = findings({ type: "sse", url });
      expect(result).toHaveLength(1);
      expect(result[0]).toMatchObject({ rule: "insecure-remote-url", severity: "medium", server: "s", location: "url" });
      expect(result[0].message).toContain("https://");
    },
  );

  it("flags plain ws:// to a remote host", () => {
    const result = findings({ url: "ws://mcp.example.com/socket" });
    expect(result).toHaveLength(1);
    expect(result[0].message).toContain("wss://");
  });

  it.each([
    "http://localhost:3000/sse",
    "http://localhost/mcp",
    "http://127.0.0.1:3000/mcp",
    "http://127.1.2.3/mcp",
    "http://[::1]:8080/mcp",
    "http://app.localhost:4000/mcp",
    "http://0.0.0.0:3000/mcp",
    "ws://localhost:3000/socket",
  ])("does not flag %j, which stays on this machine", (url) => {
    expect(findings({ url })).toEqual([]);
  });

  it("flags an http endpoint passed as an argument, such as mcp-remote", () => {
    const result = findings({ command: "npx", args: ["-y", "mcp-remote@1.0.0", "http://remote.example.com/sse"] });
    expect(result).toHaveLength(1);
    expect(result[0].location).toBe("args[2]");
  });
});

describe("credentials inside URLs", () => {
  it.each([
    "https://user:pw@mcp.example.com/mcp",
    "https://token@mcp.example.com/mcp",
    "http://localhost:3000/?x=1",
  ])("checks %j", (url) => {
    const result = findings({ url });
    if (url.includes("@")) {
      expect(result).toHaveLength(1);
      expect(result[0].severity).toBe("high");
      expect(result[0].message).toContain("username or password");
    } else {
      expect(result).toEqual([]);
    }
  });

  it("masks the password in the evidence", () => {
    const result = findings({ url: "https://user:pw@mcp.example.com/mcp" });
    expect(result[0].evidence).toBe("https://user:****@mcp.example.com/mcp");
    expect(result[0].evidence).not.toContain("pw@");
  });

  it("flags credentials in a URL given as --url=VALUE", () => {
    const result = findings({ command: "node", args: ["server.js", "--url=https://u:secret@mcp.example.com"] });
    expect(result).toHaveLength(1);
    expect(result[0]).toMatchObject({ severity: "high", location: "args[1]" });
    expect(result[0].evidence).not.toContain("secret");
  });

  it("reports both the credentials and plain HTTP when both apply", () => {
    const result = findings({ url: "http://user:pw@mcp.example.com/mcp" });
    expect(result.map((f) => f.severity)).toEqual(["high", "medium"]);
  });
});

describe("raw IP addresses", () => {
  it("flags a public IP over https at low severity", () => {
    const result = findings({ url: "https://8.8.8.8/mcp" });
    expect(result).toHaveLength(1);
    expect(result[0].severity).toBe("low");
    expect(result[0].message).toContain("8.8.8.8");
  });

  it("flags a public IPv6 address", () => {
    expect(findings({ url: "https://[2606:4700::1111]/mcp" })).toHaveLength(1);
  });

  it("flags a public IP over plain http for both problems", () => {
    const result = findings({ url: "http://8.8.8.8/mcp" });
    expect(result.map((f) => f.severity)).toEqual(["medium", "medium"]);
  });

  it.each(["https://192.168.1.10/mcp", "https://10.0.0.5/mcp", "https://172.16.0.9/mcp", "https://[fd00::1]/mcp"])(
    "does not flag the private address in %j as a public IP",
    (url) => {
      expect(findings({ url })).toEqual([]);
    },
  );

  it("classifies hosts correctly", () => {
    expect(isLocalHost("localhost")).toBe(true);
    expect(isLocalHost("[::1]")).toBe(true);
    expect(isLocalHost("mcp.example.com")).toBe(false);
    expect(isPublicIp("1.1.1.1")).toBe(true);
    expect(isPublicIp("172.31.255.1")).toBe(false);
    expect(isPublicIp("172.32.0.1")).toBe(true);
    expect(isPublicIp("169.254.1.1")).toBe(false);
    expect(isPublicIp("mcp.example.com")).toBe(false);
  });
});

describe("unexpected schemes", () => {
  it.each(["ftp://example.com/mcp", "smb://server/share", "gopher://example.com"])(
    "flags %j at medium severity",
    (url) => {
      const result = findings({ url });
      expect(result).toHaveLength(1);
      expect(result[0].severity).toBe("medium");
    },
  );

  it.each(["file:///etc/passwd", "javascript://example.com/%0aalert(1)"])("flags %j at high severity", (url) => {
    const result = findings({ url });
    expect(result).toHaveLength(1);
    expect(result[0].severity).toBe("high");
    expect(result[0].message).toMatch(/^The server URL uses/);
  });

  it("notes a URL with no scheme at low severity", () => {
    const result = findings({ url: "//mcp.example.com/mcp" });
    expect(result).toHaveLength(1);
    expect(result[0].severity).toBe("low");
  });

  it("notes an invalid URL at low severity", () => {
    const result = findings({ url: "https://" });
    expect(result).toHaveLength(1);
    expect(result[0].severity).toBe("low");
  });
});

describe("remote URLs: safe cases", () => {
  it.each([
    { type: "http", url: "https://mcp.example.com/mcp" },
    { type: "sse", url: "https://mcp.example.com/sse" },
    { url: "wss://mcp.example.com/socket" },
    { url: "${MCP_URL}" },
    { url: "${env:MCP_URL}" },
    { command: "node", args: ["server.js", "--port", "3000"] },
    { command: "npx", args: ["-y", "mcp-remote@1.0.0", "https://remote.example.com/sse"] },
    { command: "node", args: ["C:\\tools\\server.js"] },
  ])("does not flag %j", (entry) => {
    expect(findings(entry)).toEqual([]);
  });

  it("works the same on a VS Code servers config", () => {
    const result = parseMcpConfig(
      JSON.stringify({ servers: { s: { type: "http", url: "http://mcp.example.com/mcp" } } }),
    );
    if (!result.ok) throw new Error(result.error);
    expect(detectInsecureRemoteUrls(result.config.servers[0])).toHaveLength(1);
  });
});

describe("URL placeholders", () => {
  it.each(["%MCP_SERVER_URL%", "{{MCP_SERVER_URL}}", "${MCP_SERVER_URL}", "$MCP_SERVER_URL"])(
    "skips %s instead of reporting an invalid URL",
    (url) => {
      expect(findings({ url })).toEqual([]);
    },
  );
});
