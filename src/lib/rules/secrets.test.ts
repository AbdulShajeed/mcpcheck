import { describe, expect, it } from "vitest";
import { parseMcpConfig, type NormalizedServer } from "@/lib/config/parse";
import { detectHardcodedSecrets, maskSecret } from "./secrets";

// Fake values shaped like real tokens. None of these are real credentials.
const FAKE = {
  openai: "sk-proj-" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9v",
  anthropic: "sk-ant-api03-" + "Zx9Yw8Vu7Ts6Rq5Po4Nm3Lk2Ji1H",
  github: "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8",
  githubPat: "github_pat_" + "11ABCDEFG0aBcDeFgHiJkL_mNoPqRsTuVwXyZ0123456789",
  slack: "xoxb-" + "123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx",
  aws: "AKIA" + "IOSFODNN7EXAMPLE",
  google: "AIza" + "SyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q",
  stripe: "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc",
  jwt: "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
};

function server(entry: Record<string, unknown>, name = "test"): NormalizedServer {
  const result = parseMcpConfig(JSON.stringify({ mcpServers: { [name]: entry } }));
  if (!result.ok) throw new Error(result.error);
  return result.config.servers[0];
}

function locations(entry: Record<string, unknown>): string[] {
  return detectHardcodedSecrets(server(entry)).map((f) => f.location);
}

describe("hardcoded secrets: real-looking tokens", () => {
  it.each(Object.entries(FAKE))("flags a %s-style token in env", (_kind, token) => {
    const findings = detectHardcodedSecrets(server({ command: "node", env: { SOME_VALUE: token } }));
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ rule: "hardcoded-secret", severity: "high", location: "env.SOME_VALUE" });
  });

  it("flags a token in a header, with or without the Bearer scheme", () => {
    expect(locations({ url: "https://mcp.example.com", headers: { Authorization: `Bearer ${FAKE.github}` } })).toEqual([
      "headers.Authorization",
    ]);
    expect(locations({ url: "https://mcp.example.com", headers: { "X-Api-Key": FAKE.openai } })).toEqual([
      "headers.X-Api-Key",
    ]);
  });

  it("flags a token passed as a bare argument", () => {
    expect(locations({ command: "npx", args: ["-y", "some-server", FAKE.slack] })).toEqual(["args[2]"]);
  });

  it("flags a token given after a secret flag or with =", () => {
    expect(locations({ command: "server", args: ["--api-key", "abcd1234efgh"] })).toEqual(["args[1]"]);
    expect(locations({ command: "server", args: ["--token=abcd1234efgh"] })).toEqual(["args[0]"]);
    expect(locations({ command: "server", args: ["GITHUB_TOKEN=abcd1234efgh"] })).toEqual(["args[0]"]);
  });

  it("flags credentials inside a connection URL", () => {
    expect(locations({ command: "server", args: ["postgres://admin:hunter2pass@db.example.com/app"] })).toContain(
      "args[0]",
    );
  });

  it("flags a random-looking value under a secret-sounding name", () => {
    const findings = detectHardcodedSecrets(
      server({ command: "node", env: { SERVICE_API_KEY: "Qz8vN2pL5xR7tY1wB4cD6fG9" } }),
    );
    expect(findings).toHaveLength(1);
    expect(findings[0].severity).toBe("high");
  });

  it("flags a fixed password under a secret-sounding name at medium severity", () => {
    const findings = detectHardcodedSecrets(server({ command: "node", env: { DB_PASSWORD: "correct horse" } }));
    expect(findings).toHaveLength(1);
    expect(findings[0].severity).toBe("medium");
  });

  it("never repeats the secret in full in the finding", () => {
    const findings = detectHardcodedSecrets(server({ command: "node", env: { KEY_VALUE: FAKE.openai } }));
    expect(findings[0].evidence).not.toContain(FAKE.openai);
    expect(findings[0].message).not.toContain(FAKE.openai);
    expect(findings[0].evidence.startsWith("sk-p")).toBe(true);
    expect(maskSecret("short")).toBe("*****");
  });

  it("reports the server name on each finding", () => {
    const findings = detectHardcodedSecrets(server({ command: "node", env: { T: FAKE.github } }, "github"));
    expect(findings[0].server).toBe("github");
  });
});

describe("hardcoded secrets: safe placeholders and ordinary values", () => {
  it.each([
    "${GITHUB_TOKEN}",
    "${env:GITHUB_TOKEN}",
    "${input:github-token}",
    "$GITHUB_TOKEN",
    "%GITHUB_TOKEN%",
    "Bearer ${GITHUB_TOKEN}",
    "Bearer ${env:GITHUB_TOKEN}",
    "",
  ])("does not flag the placeholder %j", (value) => {
    expect(detectHardcodedSecrets(server({ command: "node", env: { GITHUB_TOKEN: value } }))).toEqual([]);
    expect(
      detectHardcodedSecrets(server({ url: "https://mcp.example.com", headers: { Authorization: value } })),
    ).toEqual([]);
  });

  it("does not flag placeholders in arguments", () => {
    expect(
      locations({ command: "server", args: ["--api-key", "${API_KEY}", "--token=${env:TOKEN}", "${input:key}"] }),
    ).toEqual([]);
  });

  it("does not flag ordinary settings, paths and URLs", () => {
    expect(
      locations({
        command: "npx",
        args: ["-y", "@modelcontextprotocol/server-filesystem", "/Users/me/projects/demo", "--port=3000"],
        env: {
          LOG_LEVEL: "debug",
          NODE_ENV: "production",
          DATA_DIR: "/home/me/.local/share/mcp-data",
          BASE_URL: "https://api.example.com/v1",
          PUBLIC_KEY: "not-really-secret-but-public",
        },
      }),
    ).toEqual([]);
  });

  it("does not flag documentation placeholders like your-api-key-here", () => {
    expect(locations({ command: "node", env: { API_KEY: "your-api-key-here" } })).toEqual([]);
    expect(locations({ command: "node", env: { API_KEY: "<your-api-key>" } })).toEqual([]);
  });

  it("works the same on a VS Code servers config", () => {
    const result = parseMcpConfig(
      JSON.stringify({ servers: { gh: { type: "stdio", command: "node", env: { GITHUB_TOKEN: FAKE.github } } } }),
    );
    if (!result.ok) throw new Error(result.error);
    expect(detectHardcodedSecrets(result.config.servers[0])).toHaveLength(1);
  });
});

describe("harmless names that contain KEY, TOKEN or AUTH", () => {
  it.each([
    "PRIMARY_KEY",
    "FOREIGN_KEY",
    "SORT_KEY",
    "PARTITION_KEY",
    "CACHE_KEY",
    "HOTKEY",
    "SSH_KEY_PATH",
    "TLS_KEY_FILE",
    "MAX_TOKENS_COUNT",
    "TOKEN_LIMIT",
    "AUTH_TYPE",
    "AUTH_METHOD",
  ])("does not flag %s with an ordinary value", (name) => {
    expect(locations({ command: "node", env: { [name]: "created-at-desc" } })).toEqual([]);
  });

  it("still flags a real token shape even under a harmless name", () => {
    expect(
      locations({ command: "node", env: { CACHE_KEY: "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8" } }),
    ).toHaveLength(1);
  });

  it("still flags secret-sounding names", () => {
    expect(locations({ command: "node", env: { API_TOKEN: "fixed-token-value" } })).toHaveLength(1);
    expect(locations({ command: "node", env: { AUTH_HEADER_SECRET: "fixed-secret-value" } })).toHaveLength(1);
  });
});
