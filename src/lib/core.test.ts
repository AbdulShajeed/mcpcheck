import { readdirSync, readFileSync, statSync } from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  auditConfigText,
  defaultStyleFor,
  hardenConfigText,
  parseMcpConfig,
  renderMarkdownReport,
  RULE_METADATA,
  RULES,
} from "./core";
import { EXAMPLE_CONFIGS } from "@/lib/examples/samples";

const FAKE_GITHUB = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8";

const RISKY = JSON.stringify(
  {
    mcpServers: {
      github: {
        command: "npx",
        args: ["-y", "@modelcontextprotocol/server-github"],
        env: { GITHUB_PERSONAL_ACCESS_TOKEN: FAKE_GITHUB },
      },
      files: { command: "npx", args: ["-y", "@modelcontextprotocol/server-filesystem@1.0.2", "/"] },
    },
  },
  null,
  2,
);

describe("core module: parse -> audit -> harden -> report", () => {
  it("runs the full flow on a risky config", () => {
    const parsed = parseMcpConfig(RISKY);
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;
    expect(parsed.config.servers.map((s) => s.name)).toEqual(["github", "files"]);

    const audited = auditConfigText(RISKY);
    expect(audited.ok).toBe(true);
    if (!audited.ok) return;
    expect(audited.report.risk).toBe("high");
    const rules = new Set(audited.report.findings.map((f) => f.rule));
    expect(rules).toContain("hardcoded-secret");
    expect(rules).toContain("unpinned-package");
    expect(rules).toContain("broad-filesystem");

    const hardened = hardenConfigText(RISKY);
    expect(hardened.ok).toBe(true);
    if (!hardened.ok) return;
    expect(hardened.result.json).not.toContain(FAKE_GITHUB);
    expect(hardened.result.replacements.length).toBeGreaterThan(0);

    const reaudited = auditConfigText(hardened.result.json);
    expect(reaudited.ok).toBe(true);
    if (!reaudited.ok) return;
    expect(reaudited.report.findings.filter((f) => f.rule === "hardcoded-secret")).toEqual([]);
    // Hardening only swaps secrets; other findings stay.
    expect(reaudited.report.findings.map((f) => f.rule)).toContain("broad-filesystem");

    const markdown = renderMarkdownReport(audited.report, { replacements: hardened.result.replacements });
    expect(markdown).toContain("# MCPCheck audit report");
    expect(markdown).not.toContain(FAKE_GITHUB);
    for (const replacement of hardened.result.replacements) {
      expect(markdown).toContain(replacement.varName);
    }
  });

  it("uses the VS Code placeholder style for VS Code configs", () => {
    const text = JSON.stringify({
      servers: { api: { type: "stdio", command: "node", args: ["s.js"], env: { API_KEY: "fixed-api-key-value" } } },
    });
    const parsed = parseMcpConfig(text);
    if (!parsed.ok) throw new Error(parsed.error);
    const hardened = hardenConfigText(text, { style: defaultStyleFor(parsed.config.format) });
    if (!hardened.ok) throw new Error(hardened.error);
    expect(hardened.result.json).toContain("${env:");
  });

  it("reports malformed JSON without throwing", () => {
    const result = auditConfigText("{ not json");
    expect(result.ok).toBe(false);
    const hardened = hardenConfigText("{ not json");
    expect(hardened.ok).toBe(false);
  });

  it.each(EXAMPLE_CONFIGS.filter((e) => e.kind === "clean").map((e) => [e.label, e.config] as const))(
    "produces a clean report for %s",
    (_label, config) => {
      const result = auditConfigText(config);
      if (!result.ok) throw new Error(result.error);
      expect(result.report.risk).toBe("none");
      expect(renderMarkdownReport(result.report)).toMatch(/none/i);
    },
  );

  it("exposes metadata for every registered rule", () => {
    for (const rule of RULES) {
      expect(RULE_METADATA[rule.id].title).toBe(rule.title);
    }
  });
});

describe("core module: no UI or framework imports", () => {
  const libDir = path.resolve(import.meta.dirname);
  const srcDir = path.resolve(libDir, "..");

  function sourceFiles(dir: string): string[] {
    return readdirSync(dir).flatMap((name) => {
      const full = path.join(dir, name);
      if (statSync(full).isDirectory()) return sourceFiles(full);
      return /\.tsx?$/.test(name) && !/\.test\.tsx?$/.test(name) ? [full] : [];
    });
  }

  function importsOf(file: string): string[] {
    const source = readFileSync(file, "utf8");
    return [...source.matchAll(/(?:^|\n)\s*(?:import|export)\b[^;]*?from\s+["']([^"']+)["']|import\(\s*["']([^"']+)["']\s*\)/g)].map(
      (m) => m[1] ?? m[2],
    );
  }

  function resolveImport(from: string, spec: string): string | null {
    let base: string;
    if (spec.startsWith("@/")) base = path.join(srcDir, spec.slice(2));
    else if (spec.startsWith(".")) base = path.resolve(path.dirname(from), spec);
    else return null;
    for (const candidate of [base, base + ".ts", base + ".tsx", path.join(base, "index.ts")]) {
      try {
        if (statSync(candidate).isFile()) return candidate;
      } catch {
        // try the next candidate
      }
    }
    throw new Error("Cannot resolve " + spec + " from " + from);
  }

  it("reaches only plain TypeScript modules from src/lib/core.ts", () => {
    const entry = path.join(libDir, "core.ts");
    const seen = new Set<string>();
    const queue = [entry];
    const external: string[] = [];
    while (queue.length > 0) {
      const file = queue.pop() as string;
      if (seen.has(file)) continue;
      seen.add(file);
      expect(file.endsWith(".tsx"), file + " is a React component file").toBe(false);
      expect(path.relative(libDir, file).startsWith(".."), file + " is outside src/lib").toBe(false);
      for (const spec of importsOf(file)) {
        const resolved = resolveImport(file, spec);
        if (resolved === null) external.push(spec);
        else queue.push(resolved);
      }
    }
    expect(seen.size).toBeGreaterThan(8);
    for (const spec of external) {
      expect(spec, "external import " + spec).not.toMatch(/^(react|react-dom|next)(\/|$)/);
    }
    // Only zod (validation) is allowed from outside src/lib.
    expect([...new Set(external)].sort()).toEqual(["zod"]);
  });

  it("keeps every library module free of react and next imports", () => {
    for (const file of sourceFiles(libDir)) {
      for (const spec of importsOf(file)) {
        expect(spec, file).not.toMatch(/^(react|react-dom|next)(\/|$)/);
        expect(spec, file).not.toMatch(/^@\/(components|app)\//);
      }
    }
  });
});
