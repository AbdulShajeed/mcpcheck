import { describe, expect, it } from "vitest";
import { auditConfigText, RULES } from "@/lib/audit/run";
import { EXAMPLE_CONFIGS, getExampleById } from "./samples";

describe("example MCP configs", () => {
  it("covers Cursor, Claude Desktop and VS Code with both risky and clean samples", () => {
    const clients = new Set(EXAMPLE_CONFIGS.map((e) => e.client));
    expect(clients).toEqual(new Set(["Cursor", "Claude Desktop", "VS Code"]));

    for (const client of ["Cursor", "Claude Desktop", "VS Code"] as const) {
      const kinds = new Set(
        EXAMPLE_CONFIGS.filter((e) => e.client === client).map((e) => e.kind),
      );
      expect(kinds).toEqual(new Set(["risky", "clean"]));
    }
  });

  it("uses unique IDs and resolves each sample via getExampleById", () => {
    const ids = EXAMPLE_CONFIGS.map((e) => e.id);
    expect(new Set(ids).size).toBe(ids.length);

    for (const example of EXAMPLE_CONFIGS) {
      expect(getExampleById(example.id)).toBe(example);
    }
    expect(getExampleById("does-not-exist")).toBeUndefined();
  });

  it("demonstrates all six audit rules across the risky examples", () => {
    const coveredRules = new Set<string>();
    for (const example of EXAMPLE_CONFIGS.filter((e) => e.kind === "risky")) {
      const result = auditConfigText(example.config);
      expect(result.ok).toBe(true);
      if (result.ok) {
        for (const finding of result.report.findings) {
          coveredRules.add(finding.rule);
        }
      }
    }
    expect(coveredRules).toEqual(new Set(RULES.map((r) => r.id)));
  });

  it.each(EXAMPLE_CONFIGS)(
    "$id parses cleanly and matches its expected risk ($expectedRisk) and rules",
    (example) => {
      const result = auditConfigText(example.config);
      expect(result.ok).toBe(true);
      if (!result.ok) return;

      const { report } = result;
      expect(report.format).toBe(example.format);
      expect(report.warnings).toEqual([]);
      expect(report.servers.length).toBeGreaterThan(0);
      expect(report.risk).toBe(example.expectedRisk);

      const triggeredRules = new Set(report.findings.map((f) => f.rule));
      expect(triggeredRules).toEqual(new Set(example.expectedRules));

      if (example.kind === "clean") {
        expect(report.findings).toEqual([]);
      } else {
        expect(report.findings.length).toBeGreaterThanOrEqual(
          example.expectedRules.length,
        );
      }
    },
  );
});
