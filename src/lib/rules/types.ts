import type { NormalizedServer } from "@/lib/config/parse";

export type Severity = "high" | "medium" | "low";

export type RuleId = "hardcoded-secret" | "unpinned-package";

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
