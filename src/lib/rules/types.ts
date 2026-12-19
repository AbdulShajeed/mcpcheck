import type { ConfigFormat, NormalizedServer } from "@/lib/config/parse";

export type Severity = "high" | "medium" | "low";

export type RuleId =
  | "hardcoded-secret"
  | "unpinned-package"
  | "shell-wrapper"
  | "broad-filesystem"
  | "insecure-remote-url"
  | "dangerous-env";

/** One problem a rule found on one server. */
export interface Finding {
  rule: RuleId;
  severity: Severity;
  /** Name of the server the finding belongs to. */
  server: string;
  /** Where it was found, for example `env.API_KEY` or `args[2]`. */
  location: string;
  message: string;
  /** The value involved, with any secret masked. */
  evidence: string;
}

export type Rule = (server: NormalizedServer) => Finding[];

/** Overall risk of a server or a whole config, from no findings up to high. */
export type RiskLevel = "none" | "low" | "medium" | "high";

/** How many findings of each severity there are. */
export type SeverityCounts = Record<Severity, number>;

/** The result of running every rule on one server. */
export interface ServerAudit {
  server: NormalizedServer;
  name: string;
  /** All findings for this server, most severe first. */
  findings: Finding[];
  counts: SeverityCounts;
  risk: RiskLevel;
}

/** The result of auditing a whole parsed config. */
export interface AuditReport {
  format: ConfigFormat;
  servers: ServerAudit[];
  /** All findings across all servers, grouped by server. */
  findings: Finding[];
  counts: SeverityCounts;
  risk: RiskLevel;
  /** Non-fatal issues from parsing, such as an entry that is not an object. */
  warnings: string[];
}
