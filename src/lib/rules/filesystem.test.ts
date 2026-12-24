import { describe, expect, it } from "vitest";
import { parseMcpConfig, type NormalizedServer } from "@/lib/config/parse";
import { detectBroadFilesystem } from "./filesystem";

function server(entry: Record<string, unknown>): NormalizedServer {
  const result = parseMcpConfig(JSON.stringify({ mcpServers: { s: entry } }));
  if (!result.ok) throw new Error(result.error);
  return result.config.servers[0];
}

function findings(entry: Record<string, unknown>) {
  return detectBroadFilesystem(server(entry));
}

function severities(entry: Record<string, unknown>) {
  return findings(entry).map((f) => [f.severity, f.location]);
}

describe("broad filesystem roots", () => {
  it.each([
    "/",
    "//",
    "/.",
    "~",
    "~/",
    "~/.",
    "$HOME",
    "${HOME}",
    "$HOME/",
    "%USERPROFILE%",
    "C:\\",
    "C:/",
    "D:\\",
    "file:///",
    "file:///C:/",
  ])("flags %j as a root or home folder at high severity", (path) => {
    const result = findings({ command: "srv", args: [path] });
    expect(result).toHaveLength(1);
    expect(result[0]).toMatchObject({ rule: "broad-filesystem", severity: "high", server: "s", location: "args[0]" });
    expect(result[0].evidence).toBe(path);
  });

  it("flags the filesystem server example pointed at /", () => {
    const result = findings({
      command: "npx",
      args: ["-y", "@modelcontextprotocol/server-filesystem@1.0.0", "/"],
    });
    expect(result).toHaveLength(1);
    expect(result[0].location).toBe("args[2]");
    expect(result[0].message).toContain("root of the filesystem");
  });

  it("flags paths given through --root, --dir= and --allowed-directory", () => {
    expect(severities({ command: "srv", args: ["--root", "/"] })).toEqual([["high", "args[1]"]]);
    expect(severities({ command: "srv", args: ["--dir=~"] })).toEqual([["high", "args[0]"]]);
    expect(severities({ command: "srv", args: ["--allowed-directory", "$HOME"] })).toEqual([["high", "args[1]"]]);
  });

  it("flags the host side of docker volume mounts", () => {
    expect(severities({ command: "docker", args: ["run", "-i", "--rm", "-v", "/:/host", "mcp/fs"] })).toEqual([
      ["high", "args[4]"],
    ]);
    expect(severities({ command: "docker", args: ["run", "-v", "$HOME:/root", "img"] })).toEqual([
      ["high", "args[2]"],
    ]);
    expect(severities({ command: "docker", args: ["run", "--volume=~/.ssh:/keys:ro", "img"] })).toEqual([
      ["high", "args[1]"],
    ]);
  });

  it("flags a root or home folder used as the working directory", () => {
    expect(severities({ command: "srv", args: ["./data"], cwd: "/" })).toEqual([["high", "cwd"]]);
    expect(severities({ command: "srv", cwd: "~" })).toEqual([["high", "cwd"]]);
    expect(findings({ command: "srv", cwd: "/" })[0].message).toMatch(/^The working directory/);
  });

  it("flags the folder that holds every user's home at high severity", () => {
    expect(severities({ command: "srv", args: ["/home"] })).toEqual([["high", "args[0]"]]);
    expect(severities({ command: "srv", args: ["/Users/"] })).toEqual([["high", "args[0]"]]);
    expect(severities({ command: "srv", args: ["C:\\Users"] })).toEqual([["high", "args[0]"]]);
  });

  it("flags one user's whole home folder at medium severity", () => {
    for (const path of ["/home/me", "/Users/me/", "/root", "C:\\Users\\me"]) {
      const result = findings({ command: "srv", args: [path] });
      expect(result, path).toHaveLength(1);
      expect(result[0].severity, path).toBe("medium");
    }
  });
});

describe("sensitive folders", () => {
  it.each([
    "~/.ssh",
    "~/.ssh/",
    "/home/me/.ssh/id_ed25519",
    "~/.aws",
    "/home/me/.aws/credentials",
    "~/.gnupg",
    "$HOME/.gnupg/",
    "~/.kube/config",
    "~/.docker/config.json",
    "~/.config/gh",
    "~/.npmrc",
    "~/.git-credentials",
    "~/.config",
    "/etc",
    "/etc/passwd",
    "/etc/shadow",
    "/proc",
    "/var/run/docker.sock",
    "C:\\Users\\me\\.ssh",
  ])("flags %j at high severity", (path) => {
    const result = findings({ command: "srv", args: [path] });
    expect(result).toHaveLength(1);
    expect(result[0].severity).toBe("high");
    expect(result[0].message).toContain("sensitive");
  });
});

describe("broad filesystem: safe cases", () => {
  it.each([
    "/home/me/projects/demo",
    "/Users/me/Documents/work",
    "~/projects",
    "$HOME/code/app",
    "C:\\Users\\me\\projects",
    "/tmp/mcp-data",
    "/var/data",
    "./data",
    "../shared/data",
    "/srv/files",
    "~/.config/myapp",
    "/home/me/.sshfs-cache/notes",
  ])("does not flag the narrower path %j", (path) => {
    expect(findings({ command: "srv", args: [path] })).toEqual([]);
  });

  it("does not flag ordinary arguments, URLs, flags or a project cwd", () => {
    expect(
      findings({
        command: "npx",
        args: ["-y", "some-mcp-server@1.2.3", "--port", "3000", "https://example.com/", "~someone"],
        cwd: "/home/me/projects/demo",
      }),
    ).toEqual([]);
  });

  it("does not flag a docker mount of a project folder", () => {
    expect(findings({ command: "docker", args: ["run", "-v", "/home/me/projects/demo:/data", "img"] })).toEqual([]);
  });

  it("does not flag a remote server with no paths", () => {
    expect(findings({ type: "http", url: "https://mcp.example.com/mcp" })).toEqual([]);
  });

  it("reports each location once", () => {
    expect(findings({ command: "srv", args: ["--root=/", "/"] }).map((f) => f.location)).toEqual([
      "args[0]",
      "args[1]",
    ]);
  });

  it("works the same on a VS Code servers config", () => {
    const result = parseMcpConfig(
      JSON.stringify({ servers: { s: { type: "stdio", command: "srv", args: ["/"] } } }),
    );
    if (!result.ok) throw new Error(result.error);
    expect(detectBroadFilesystem(result.config.servers[0])).toHaveLength(1);
  });
});

describe("malformed file:// URLs", () => {
  it.each(["file:///home/me/100%/", "file:///C:/data/%E0%A4%A", "file://%"])(
    "does not throw on %s",
    (value) => {
      expect(() => findings({ command: "srv", args: [value] })).not.toThrow();
      expect(() => findings({ command: "srv", cwd: value })).not.toThrow();
    },
  );

  it("still flags a malformed file URL that points at a sensitive folder", () => {
    expect(findings({ command: "srv", args: ["file:///home/me/.ssh/100%"] })).toHaveLength(1);
  });

  it("still decodes percent-encoded file URLs", () => {
    expect(severities({ command: "srv", args: ["file:///home/me/%2Essh"] })).toEqual([["high", "args[0]"]]);
  });
});
