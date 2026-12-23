import { describe, expect, it } from "vitest";
import { auditConfigText } from "@/lib/audit/run";
import { EXAMPLE_CONFIGS, getExampleById } from "@/lib/examples/samples";
import { hardenConfigText } from "@/lib/harden/config";
import type { AuditReport } from "@/lib/rules/types";
import {
  codeSpan,
  escapeMarkdown,
  renderMarkdownReport,
  safeDownloadFilename,
} from "./markdown";

const FIXED_KEY = "Qz8vN2pL5xR7tY1wB4cD6fG9";
const OPENAI_KEY = "sk-proj-" + "Ab3dEf6hIj9kLm2nOp5qRs8t";

function audit(text: string): AuditReport {
  const result = auditConfigText(text);
  if (!result.ok) throw new Error(result.error);
  return result.report;
}

function reportFor(text: string): string {
  const hardened = hardenConfigText(text);
  return renderMarkdownReport(audit(text), {
    replacements: hardened.ok ? hardened.result.replacements : [],
  });
}

describe("escapeMarkdown and codeSpan", () => {
  it("escapes Markdown control characters and flattens line breaks", () => {
    expect(escapeMarkdown("a*b_c[d]")).toBe("a\\*b\\_c\\[d\\]");
    expect(escapeMarkdown("<script>|x")).toBe("\\<script\\>\\|x");
    expect(escapeMarkdown("one\ntwo")).toBe("one two");
  });

  it("widens the code fence when the text contains backticks", () => {
    expect(codeSpan("plain")).toBe("`plain`");
    expect(codeSpan("a`b")).toBe("``a`b``");
    expect(codeSpan("`edge")).toBe("`` `edge ``");
  });
});

describe("safeDownloadFilename", () => {
  it("keeps simple names and adds the extension", () => {
    expect(safeDownloadFilename("mcp", "json")).toBe("mcp.json");
    expect(safeDownloadFilename("mcp.json", "json")).toBe("mcp.json");
  });

  it("strips paths, quotes and unsafe characters", () => {
    expect(safeDownloadFilename("../../etc/passwd", "md")).toBe("etc-passwd.md");
    expect(safeDownloadFilename('my "config" <v2>', ".MD")).toBe("my-config-v2.md");
    expect(safeDownloadFilename("...", "md")).toBe("mcpcheck.md");
    expect(safeDownloadFilename("", "")).toBe("mcpcheck.txt");
  });
});

describe("renderMarkdownReport", () => {
  it("summarizes a clean config with no findings", () => {
    const clean = getExampleById("cursor-clean")!;
    const md = reportFor(clean.config);
    expect(md).toContain("# MCPCheck audit report");
    expect(md).toContain("| Config format | mcpServers \\(Cursor, Claude Desktop\\) |");
    expect(md).toContain("| Overall risk | None |");
    expect(md).toContain("| Findings | 0 (high 0, medium 0, low 0) |");
    expect(md).toContain("No parsing warnings.");
    expect(md).toContain("No issues flagged for this server.");
    expect(md).toContain("No hardcoded secrets needed replacing.");
  });

  it("lists per-server findings for a multi-server risky config", () => {
    const risky = getExampleById("cursor-risky")!;
    const report = audit(risky.config);
    const md = reportFor(risky.config);
    expect(md).toContain("| Overall risk | High |");
    for (const server of report.servers) {
      expect(md).toContain("### " + server.name);
    }
    expect(md).toContain("Hardcoded secrets");
    expect(md).toContain("Evidence (masked):");
    expect(md).toContain("| `GITHUB_PERSONAL_ACCESS_TOKEN` | github | `env.GITHUB_PERSONAL_ACCESS_TOKEN` |");
  });

  it("includes parsing warnings", () => {
    const md = reportFor(
      JSON.stringify({
        mcpServers: {
          broken: { command: "node", args: "oops" },
          ok: { command: "node" },
        },
      }),
    );
    expect(md).toContain('Server \"broken\" was skipped');
    expect(md).toContain("### ok");
  });

  it("escapes Markdown in server names", () => {
    const md = reportFor(
      JSON.stringify({ servers: { "*bold*|[x]": { command: "node" } } }),
    );
    expect(md).toContain("### \\*bold\\*\\|\\[x\\]");
    expect(md).not.toContain("### *bold*");
  });

  it("adds the generated timestamp when given", () => {
    const md = renderMarkdownReport(audit(getExampleById("vscode-clean")!.config), {
      generatedAt: "2026-12-23T05:00:00.000Z",
    });
    expect(md).toContain("Generated: 2026\\-12\\-23T05:00:00\\.000Z");
  });

  it("never includes raw secrets, only masked evidence", () => {
    const text = JSON.stringify({
      mcpServers: {
        github: { command: "node", env: { GITHUB_TOKEN: FIXED_KEY } },
        remote: {
          url: "https://mcp.example.com",
          headers: { Authorization: "Bearer " + OPENAI_KEY },
        },
      },
    });
    const md = reportFor(text);
    expect(md).toContain("Evidence (masked):");
    expect(md).not.toContain(FIXED_KEY);
    expect(md).not.toContain(OPENAI_KEY);
    expect(md).toContain("`GITHUB_TOKEN`");
  });

  it("never includes raw secrets for any labelled example", () => {
    for (const example of EXAMPLE_CONFIGS) {
      const md = reportFor(example.config);
      expect(md, example.id).not.toContain(FIXED_KEY);
      expect(md, example.id).not.toContain("Kx9mP4qR7tW2yB5nC8vF3jL6");
    }
  });
});
