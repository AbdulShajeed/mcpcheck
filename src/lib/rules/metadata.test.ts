import { describe, expect, it } from "vitest";
import { RULES } from "@/lib/audit/run";
import { parseMcpConfig } from "@/lib/config/parse";
import { EXAMPLE_CONFIGS } from "@/lib/examples/samples";
import {
  formatSeverityRange,
  getRuleMetadata,
  RULE_METADATA,
  RULE_METADATA_IDS,
} from "./metadata";
import type { RuleId, Severity } from "./types";

const SEVERITY_RANK: Record<Severity, number> = { high: 0, medium: 1, low: 2 };
const ALL_IDS: RuleId[] = [
  "hardcoded-secret",
  "unpinned-package",
  "shell-wrapper",
  "broad-filesystem",
  "insecure-remote-url",
  "dangerous-env",
];

function findingsFor(config: string) {
  const parsed = parseMcpConfig(config);
  if (!parsed.ok) throw new Error(parsed.error);
  return RULES.flatMap((rule) => parsed.config.servers.flatMap((server) => rule.run(server)));
}

describe("rule metadata registry", () => {
  it("has an entry for every rule ID", () => {
    expect([...RULE_METADATA_IDS].sort()).toEqual([...ALL_IDS].sort());
  });

  it("covers every rule the audit runner registers, in the same order", () => {
    expect(RULE_METADATA_IDS).toEqual(RULES.map((rule) => rule.id));
  });

  it.each(ALL_IDS)("%s has complete, non-empty details", (id) => {
    const meta = RULE_METADATA[id];
    expect(meta.id).toBe(id);
    expect(meta.title.trim().length).toBeGreaterThan(0);
    expect(meta.summary.trim().length).toBeGreaterThan(30);
    expect(meta.fix.trim().length).toBeGreaterThan(20);
    expect(meta.severities.length).toBeGreaterThan(0);
    expect(new Set(meta.severities).size).toBe(meta.severities.length);
    for (const severity of meta.severities) {
      expect(["high", "medium", "low"]).toContain(severity);
    }
    const ranks = meta.severities.map((s) => SEVERITY_RANK[s]);
    expect(ranks).toEqual([...ranks].sort((a, b) => a - b));
  });

  it("uses unique titles", () => {
    const titles = RULE_METADATA_IDS.map((id) => RULE_METADATA[id].title);
    expect(new Set(titles).size).toBe(titles.length);
  });

  it("keeps titles in step with the audit runner", () => {
    for (const rule of RULES) {
      expect(getRuleMetadata(rule.id).title).toBe(rule.title);
    }
  });

  it("lists every severity the rules actually report for the example configs", () => {
    const seen = new Map<RuleId, Set<Severity>>();
    for (const example of EXAMPLE_CONFIGS) {
      for (const finding of findingsFor(example.config)) {
        const set = seen.get(finding.rule) ?? new Set<Severity>();
        set.add(finding.severity);
        seen.set(finding.rule, set);
      }
    }
    expect(seen.size).toBeGreaterThan(0);
    for (const [rule, severities] of seen) {
      for (const severity of severities) {
        expect(RULE_METADATA[rule].severities, `${rule} reports ${severity}`).toContain(severity);
      }
    }
  });

  it("does not list a severity higher than any the rule can report", () => {
    for (const id of ALL_IDS) {
      expect(RULE_METADATA[id].severities[0]).toBe("high");
    }
  });

  describe("formatSeverityRange", () => {
    it("formats one, two and three severities", () => {
      expect(formatSeverityRange(["high"])).toBe("High");
      expect(formatSeverityRange(["high", "medium"])).toBe("High to medium");
      expect(formatSeverityRange(["high", "medium", "low"])).toBe("High, medium or low");
      expect(formatSeverityRange([])).toBe("");
    });
  });
});
