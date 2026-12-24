import {
  parseMcpConfig,
  type NormalizedConfig,
  type NormalizedServer,
  type ParseErrorCode,
} from "@/lib/config/parse";
import { RULE_METADATA } from "@/lib/rules/metadata";
import { detectDangerousEnv } from "@/lib/rules/dangerous-env";
import { detectBroadFilesystem } from "@/lib/rules/filesystem";
import { detectInsecureRemoteUrls } from "@/lib/rules/remote-url";
import { detectHardcodedSecrets } from "@/lib/rules/secrets";
import { detectShellWrappers } from "@/lib/rules/shell";
import type {
  AuditReport,
  Finding,
  RiskLevel,
  Rule,
  RuleId,
  ServerAudit,
  Severity,
  SeverityCounts,
} from "@/lib/rules/types";
import { detectUnpinnedPackages } from "@/lib/rules/unpinned";

export interface RuleInfo {
  id: RuleId;
  title: string;
  run: Rule;
}

/** Every check MCPCheck runs, in the order findings are listed within a severity. Titles come from the shared rule metadata. */
export const RULES: readonly RuleInfo[] = [
  { id: "hardcoded-secret", title: RULE_METADATA["hardcoded-secret"].title, run: detectHardcodedSecrets },
  { id: "unpinned-package", title: RULE_METADATA["unpinned-package"].title, run: detectUnpinnedPackages },
  { id: "shell-wrapper", title: RULE_METADATA["shell-wrapper"].title, run: detectShellWrappers },
  { id: "broad-filesystem", title: RULE_METADATA["broad-filesystem"].title, run: detectBroadFilesystem },
  { id: "insecure-remote-url", title: RULE_METADATA["insecure-remote-url"].title, run: detectInsecureRemoteUrls },
  { id: "dangerous-env", title: RULE_METADATA["dangerous-env"].title, run: detectDangerousEnv },
];

const SEVERITY_ORDER: Record<Severity, number> = { high: 0, medium: 1, low: 2 };

export function emptyCounts(): SeverityCounts {
  return { high: 0, medium: 0, low: 0 };
}

export function countSeverities(findings: readonly Finding[]): SeverityCounts {
  const counts = emptyCounts();
  for (const finding of findings) counts[finding.severity]++;
  return counts;
}

/**
 * Rates risk from the findings: high if anything is high, otherwise medium or
 * low to match the most severe finding, and none when there are no findings.
 */
export function rateRisk(counts: SeverityCounts): RiskLevel {
  if (counts.high > 0) return "high";
  if (counts.medium > 0) return "medium";
  if (counts.low > 0) return "low";
  return "none";
}

function sortFindings(findings: Finding[]): Finding[] {
  const ruleOrder = new Map(RULES.map((rule, i) => [rule.id, i]));
  return findings
    .map((finding, index) => ({ finding, index }))
    .sort(
      (a, b) =>
        SEVERITY_ORDER[a.finding.severity] - SEVERITY_ORDER[b.finding.severity] ||
        (ruleOrder.get(a.finding.rule) ?? 0) - (ruleOrder.get(b.finding.rule) ?? 0) ||
        a.index - b.index,
    )
    .map(({ finding }) => finding);
}

/** Runs every rule on one server. */
export function auditServer(server: NormalizedServer): ServerAudit {
  const findings = sortFindings(RULES.flatMap((rule) => rule.run(server)));
  const counts = countSeverities(findings);
  return { server, name: server.name, findings, counts, risk: rateRisk(counts) };
}

/** Runs every rule on every server of a parsed config and summarizes the result. */
export function auditConfig(config: NormalizedConfig): AuditReport {
  const servers = config.servers.map(auditServer);
  const findings = servers.flatMap((s) => s.findings);
  const counts = countSeverities(findings);
  return {
    format: config.format,
    servers,
    findings,
    counts,
    risk: rateRisk(counts),
    warnings: [...config.warnings],
  };
}

export type AuditResult =
  | { ok: true; report: AuditReport }
  | { ok: false; code: ParseErrorCode; error: string };

/** Parses MCP config text in any supported format and audits it. Never throws. */
export function auditConfigText(text: string): AuditResult {
  const parsed = parseMcpConfig(text);
  if (!parsed.ok) return parsed;
  return { ok: true, report: auditConfig(parsed.config) };
}
