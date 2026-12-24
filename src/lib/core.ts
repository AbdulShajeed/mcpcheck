/**
 * Framework-free entry point for MCPCheck.
 *
 * Import from here to parse, audit, harden and report on MCP configs from a
 * script, test or other tool without pulling in React or Next.js. Every module
 * re-exported below is plain TypeScript.
 */

// Parsing and normalization
export {
  parseMcpConfig,
  type ConfigFormat,
  type NormalizedConfig,
  type NormalizedServer,
  type ParseErrorCode,
  type ParseResult,
  type Transport,
} from "@/lib/config/parse";

// Shared types
export type {
  AuditReport,
  Finding,
  RiskLevel,
  Rule,
  RuleId,
  ServerAudit,
  Severity,
  SeverityCounts,
} from "@/lib/rules/types";

// Rules
export { detectHardcodedSecrets } from "@/lib/rules/secrets";
export { detectUnpinnedPackages } from "@/lib/rules/unpinned";
export { detectShellWrappers } from "@/lib/rules/shell";
export { detectBroadFilesystem } from "@/lib/rules/filesystem";
export { detectInsecureRemoteUrls, isLocalHost, isPublicIp } from "@/lib/rules/remote-url";
export { detectDangerousEnv } from "@/lib/rules/dangerous-env";
export { isPlaceholderValue } from "@/lib/rules/placeholder";
export { maskSecret } from "@/lib/rules/secret-match";

// Rule metadata
export {
  formatSeverityRange,
  getRuleMetadata,
  RULE_METADATA,
  RULE_METADATA_IDS,
  type RuleMetadata,
} from "@/lib/rules/metadata";

// Audit runner
export {
  auditConfig,
  auditConfigText,
  auditServer,
  countSeverities,
  emptyCounts,
  rateRisk,
  RULES,
  type AuditResult,
  type RuleInfo,
} from "@/lib/audit/run";

// Hardened config generator
export {
  buildEnvExample,
  defaultStyleFor,
  formatPlaceholder,
  hardenConfigText,
  toEnvVarName,
  type HardenedConfig,
  type HardenedReplacement,
  type HardenOptions,
  type HardenResult,
  type PlaceholderStyle,
} from "@/lib/harden/config";

// Markdown report
export {
  codeSpan,
  escapeMarkdown,
  renderMarkdownReport,
  safeDownloadFilename,
  type MarkdownReportOptions,
} from "@/lib/export/markdown";
