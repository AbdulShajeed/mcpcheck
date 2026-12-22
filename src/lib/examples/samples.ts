import type { ConfigFormat } from "@/lib/config/parse";
import type { RiskLevel, RuleId } from "@/lib/rules/types";

export type ExampleClient = "Cursor" | "Claude Desktop" | "VS Code";
export type ExampleKind = "risky" | "clean";

export interface ExampleConfig {
  id: string;
  label: string;
  client: ExampleClient;
  kind: ExampleKind;
  filename: string;
  format: ConfigFormat;
  summary: string;
  expectedRisk: RiskLevel;
  expectedRules: readonly RuleId[];
  config: string;
}

function formatJson(value: unknown): string {
  return JSON.stringify(value, null, 2);
}

/**
 * Labelled example MCP configs for the /check workbench.
 * Every token and URL here is a harmless fake example value.
 */
export const EXAMPLE_CONFIGS: readonly ExampleConfig[] = [
  {
    id: "cursor-risky",
    label: "Cursor (Risky)",
    client: "Cursor",
    kind: "risky",
    filename: ".cursor/mcp.json",
    format: "mcpServers",
    summary:
      "Hardcoded API key, unpinned npx server, broad root filesystem access, and a shell wrapper.",
    expectedRisk: "high",
    expectedRules: [
      "hardcoded-secret",
      "unpinned-package",
      "broad-filesystem",
      "shell-wrapper",
    ],
    config: formatJson({
      mcpServers: {
        filesystem: {
          command: "npx",
          args: ["-y", "@modelcontextprotocol/server-filesystem", "/"],
        },
        github: {
          command: "npx",
          args: ["-y", "@modelcontextprotocol/server-github@0.6.2"],
          env: {
            GITHUB_PERSONAL_ACCESS_TOKEN: "Qz8vN2pL5xR7tY1wB4cD6fG9",
          },
        },
        scripts: {
          command: "bash",
          args: ["-c", "node ./scripts/mcp-helper.js"],
        },
      },
    }),
  },
  {
    id: "claude-risky",
    label: "Claude Desktop (Risky)",
    client: "Claude Desktop",
    kind: "risky",
    filename: "claude_desktop_config.json",
    format: "mcpServers",
    summary:
      "Hardcoded bearer token, plain HTTP remote endpoint, dangerous NODE_OPTIONS override, and an unpinned uvx runner.",
    expectedRisk: "high",
    expectedRules: [
      "hardcoded-secret",
      "insecure-remote-url",
      "dangerous-env",
      "unpinned-package",
    ],
    config: formatJson({
      mcpServers: {
        analytics: {
          type: "http",
          url: "http://mcp.example.com/analytics",
          headers: {
            "X-Api-Key": "Kx9mP4qR7tW2yB5nC8vF3jL6",
          },
        },
        git: {
          command: "uvx",
          args: ["mcp-server-git", "--repository", "/home/dev/app"],
          env: {
            NODE_OPTIONS: "--require /tmp/preload.js",
          },
        },
      },
    }),
  },
  {
    id: "vscode-risky",
    label: "VS Code (Risky)",
    client: "VS Code",
    kind: "risky",
    filename: ".vscode/mcp.json",
    format: "servers",
    summary:
      "VS Code servers format with unpinned package runner, broad home directory access, plain HTTP SSE endpoint, and LD_PRELOAD.",
    expectedRisk: "high",
    expectedRules: [
      "unpinned-package",
      "broad-filesystem",
      "insecure-remote-url",
      "dangerous-env",
    ],
    config: formatJson({
      servers: {
        workspace: {
          type: "stdio",
          command: "npx",
          args: ["-y", "@modelcontextprotocol/server-filesystem", "~"],
          env: {
            LD_PRELOAD: "/tmp/hook.so",
          },
        },
        docs: {
          type: "sse",
          url: "http://docs-mcp.example.com/sse",
        },
      },
    }),
  },
  {
    id: "cursor-clean",
    label: "Cursor (Clean)",
    client: "Cursor",
    kind: "clean",
    filename: ".cursor/mcp.json",
    format: "mcpServers",
    summary:
      "Pinned package version, scoped project folder, HTTPS remote endpoint, and environment variable placeholders.",
    expectedRisk: "none",
    expectedRules: [],
    config: formatJson({
      mcpServers: {
        filesystem: {
          command: "npx",
          args: [
            "-y",
            "@modelcontextprotocol/server-filesystem@1.0.2",
            "/home/dev/projects/demo",
          ],
          env: {
            LOG_LEVEL: "info",
          },
        },
        remote: {
          type: "http",
          url: "https://mcp.example.com/mcp",
          headers: {
            Authorization: "Bearer ${MCP_API_TOKEN}",
          },
        },
      },
    }),
  },
  {
    id: "claude-clean",
    label: "Claude Desktop (Clean)",
    client: "Claude Desktop",
    kind: "clean",
    filename: "claude_desktop_config.json",
    format: "mcpServers",
    summary:
      "Pinned local server binary with scoped directory and placeholder secret reference.",
    expectedRisk: "none",
    expectedRules: [],
    config: formatJson({
      mcpServers: {
        notes: {
          command: "npx",
          args: [
            "-y",
            "@modelcontextprotocol/server-filesystem@1.0.2",
            "/Users/dev/Documents/notes",
          ],
        },
        tracker: {
          command: "node",
          args: ["/Users/dev/tools/tracker-mcp/index.js"],
          env: {
            TRACKER_API_KEY: "${TRACKER_API_KEY}",
          },
        },
      },
    }),
  },
  {
    id: "vscode-clean",
    label: "VS Code (Clean)",
    client: "VS Code",
    kind: "clean",
    filename: ".vscode/mcp.json",
    format: "servers",
    summary:
      "VS Code servers format using a pinned stdio server and an HTTPS remote endpoint with a placeholder token.",
    expectedRisk: "none",
    expectedRules: [],
    config: formatJson({
      servers: {
        local: {
          type: "stdio",
          command: "npx",
          args: [
            "-y",
            "@modelcontextprotocol/server-memory@0.6.3",
          ],
        },
        remote: {
          type: "http",
          url: "https://mcp.example.com/v1",
          headers: {
            Authorization: "Bearer ${VSCODE_MCP_TOKEN}",
          },
        },
      },
    }),
  },
];

export function getExampleById(id: string): ExampleConfig | undefined {
  return EXAMPLE_CONFIGS.find((example) => example.id === id);
}
