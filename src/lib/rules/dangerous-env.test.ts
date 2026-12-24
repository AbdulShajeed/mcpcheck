import { describe, expect, it } from "vitest";
import { parseMcpConfig, type NormalizedServer } from "@/lib/config/parse";
import { detectDangerousEnv } from "./dangerous-env";

function server(entry: Record<string, unknown>): NormalizedServer {
  const result = parseMcpConfig(JSON.stringify({ mcpServers: { s: entry } }));
  if (!result.ok) throw new Error(result.error);
  return result.config.servers[0];
}

function findings(env: Record<string, string>, extra: Record<string, unknown> = {}) {
  return detectDangerousEnv(server({ command: "node", env, ...extra }));
}

function severityOf(env: Record<string, string>): string[] {
  return findings(env).map((f) => f.severity);
}

describe("dangerous environment variables", () => {
  it.each([
    "--require ./hook.js",
    "--require=./hook.js",
    "-r ./hook.js",
    "--import tsx",
    "--loader ./loader.mjs",
    "--experimental-loader ./loader.mjs",
  ])("flags NODE_OPTIONS=%j, which loads extra code, at high severity", (value) => {
    const result = findings({ NODE_OPTIONS: value });
    expect(result).toHaveLength(1);
    expect(result[0]).toMatchObject({
      rule: "dangerous-env",
      severity: "high",
      server: "s",
      location: "env.NODE_OPTIONS",
      evidence: `NODE_OPTIONS=${value}`,
    });
  });

  it("flags other NODE_OPTIONS values at medium severity", () => {
    expect(severityOf({ NODE_OPTIONS: "--max-old-space-size=4096" })).toEqual(["medium"]);
  });

  it("matches variable names case-insensitively", () => {
    expect(findings({ node_options: "--max-old-space-size=4096" })).toHaveLength(1);
    expect(severityOf({ ld_preload: "/tmp/x.so" })).toEqual(["high"]);
  });

  it.each(["LD_PRELOAD", "LD_AUDIT", "DYLD_INSERT_LIBRARIES", "PYTHONSTARTUP", "GIT_SSH_COMMAND", "GIT_SSH"])(
    "flags %s at high severity",
    (name) => {
      const result = findings({ [name]: "/tmp/payload" });
      expect(result).toHaveLength(1);
      expect(result[0].severity).toBe("high");
      expect(result[0].location).toBe(`env.${name}`);
    },
  );

  it.each(["PYTHONPATH", "PYTHONHOME", "LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH"])(
    "flags %s at medium severity",
    (name) => {
      expect(severityOf({ [name]: "/tmp/libs" })).toEqual(["medium"]);
    },
  );

  it.each(["0", "false", "FALSE"])("flags NODE_TLS_REJECT_UNAUTHORIZED=%j at high severity", (value) => {
    const result = findings({ NODE_TLS_REJECT_UNAUTHORIZED: value });
    expect(result).toHaveLength(1);
    expect(result[0].severity).toBe("high");
    expect(result[0].message).toContain("certificate");
  });

  it("flags other ways of turning off TLS checks", () => {
    expect(severityOf({ GIT_SSL_NO_VERIFY: "true" })).toEqual(["high"]);
    expect(severityOf({ PYTHONHTTPSVERIFY: "0" })).toEqual(["high"]);
  });

  it.each([
    [".:/usr/bin", "."],
    ["/tmp/bin:/usr/bin", "/tmp/bin"],
    ["/usr/bin:", "empty entry"],
    ["/usr/bin:./tools", "./tools"],
  ])("flags PATH=%j with the risky entry %s at high severity", (value, entry) => {
    const result = findings({ PATH: value });
    expect(result).toHaveLength(1);
    expect(result[0].severity).toBe("high");
    expect(result[0].message).toContain(entry);
  });

  it("flags a PATH override with ordinary folders at medium severity", () => {
    const result = findings({ PATH: "/opt/bin:/usr/local/bin:/usr/bin" });
    expect(result).toHaveLength(1);
    expect(result[0].severity).toBe("medium");
    expect(result[0].message).toContain("PATH is overridden");
  });

  it("notes a custom certificate authority at low severity", () => {
    expect(severityOf({ NODE_EXTRA_CA_CERTS: "/home/me/corp-ca.pem" })).toEqual(["low"]);
  });

  it("flags dangerous variables passed to docker with -e or --env", () => {
    const result = detectDangerousEnv(
      server({ command: "docker", args: ["run", "-i", "--rm", "-e", "LD_PRELOAD=/x.so", "-e", "FOO=1", "img"] }),
    );
    expect(result.map((f) => [f.severity, f.location])).toEqual([["high", "args[4]"]]);
    const second = detectDangerousEnv(
      server({ command: "docker", args: ["run", "--env", "NODE_OPTIONS=--require=/a.js", "img"] }),
    );
    expect(second.map((f) => f.location)).toEqual(["args[2]"]);
  });

  it("flags npx --node-options and NAME=VALUE arguments", () => {
    expect(
      detectDangerousEnv(server({ command: "npx", args: ["--node-options=--require=./a.js", "srv@1.0.0"] })).map(
        (f) => [f.severity, f.location],
      ),
    ).toEqual([["high", "args[0]"]]);
    expect(detectDangerousEnv(server({ command: "srv", args: ["PATH=/tmp/x"] }))).toHaveLength(1);
  });

  it("reports several dangerous variables on one server", () => {
    const result = findings({ LD_PRELOAD: "/tmp/x.so", NODE_TLS_REJECT_UNAUTHORIZED: "0", LOG_LEVEL: "debug" });
    expect(result.map((f) => f.location)).toEqual(["env.LD_PRELOAD", "env.NODE_TLS_REJECT_UNAUTHORIZED"]);
  });
});

describe("dangerous environment variables: safe cases", () => {
  it.each<Record<string, string>>([
    {},
    { LOG_LEVEL: "debug", NODE_ENV: "production" },
    { API_KEY: "${API_KEY}", GITHUB_TOKEN: "${env:GITHUB_TOKEN}" },
    { NODE_TLS_REJECT_UNAUTHORIZED: "1" },
    { GIT_SSL_NO_VERIFY: "false" },
    { LD_PRELOAD: "" },
    { NODE_OPTIONS: "" },
    { DATA_DIR: "/home/me/data", PORT: "3000" },
    { MY_PATH: "/tmp" },
    { NODE_EXTRA_CA_CERTS: "${CA_CERT}" },
  ])("does not flag %j", (env) => {
    expect(findings(env)).toEqual([]);
  });

  it("does not flag ordinary docker -e values or arguments", () => {
    expect(
      detectDangerousEnv(
        server({ command: "docker", args: ["run", "-e", "LOG_LEVEL=debug", "-e", "PORT=3000", "img", "A=B"] }),
      ),
    ).toEqual([]);
  });

  it("works the same on a VS Code servers config", () => {
    const result = parseMcpConfig(
      JSON.stringify({ servers: { s: { type: "stdio", command: "node", env: { LD_PRELOAD: "/tmp/x.so" } } } }),
    );
    if (!result.ok) throw new Error(result.error);
    expect(detectDangerousEnv(result.config.servers[0])).toHaveLength(1);
  });
});

describe("certificate file placeholders", () => {
  it.each(["{{CUSTOM_CA_FILE}}", "%CUSTOM_CA_FILE%", "${CUSTOM_CA_FILE}"])(
    "does not flag NODE_EXTRA_CA_CERTS=%s",
    (value) => {
      const result = parseMcpConfig(
        JSON.stringify({ mcpServers: { s: { command: "node", env: { NODE_EXTRA_CA_CERTS: value } } } }),
      );
      if (!result.ok) throw new Error(result.error);
      expect(detectDangerousEnv(result.config.servers[0])).toEqual([]);
    },
  );

  it("still flags a fixed certificate path", () => {
    const result = parseMcpConfig(
      JSON.stringify({ mcpServers: { s: { command: "node", env: { SSL_CERT_FILE: "/opt/corp/ca.pem" } } } }),
    );
    if (!result.ok) throw new Error(result.error);
    expect(detectDangerousEnv(result.config.servers[0])).toHaveLength(1);
  });
});
