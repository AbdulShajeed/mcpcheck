import type { RuleId, Severity } from "./types";

/** Human-readable details about one rule, shared by the audit UI, reports and docs. */
export interface RuleMetadata {
  id: RuleId;
  /** Short name shown on findings and in the rule reference. */
  title: string;
  /** Severities this rule can report, most severe first. */
  severities: readonly Severity[];
  /** One or two sentences on what the rule flags and why it matters. */
  summary: string;
  /** General advice for fixing findings from this rule. */
  fix: string;
}

/**
 * The single source of rule titles, summaries and fix guidance. Findings only
 * carry a rule ID, so UI and reports look up the wording here.
 */
export const RULE_METADATA: Readonly<Record<RuleId, RuleMetadata>> = {
  "hardcoded-secret": {
    id: "hardcoded-secret",
    title: "Hardcoded secrets",
    severities: ["high", "medium"],
    summary:
      "API keys, tokens and passwords written directly into env, headers, args or URL credentials, instead of a placeholder such as ${ENV_VAR}. They end up in git history, screenshots and shared snippets.",
    fix: "Move the secret to your environment or secret manager and reference it with a ${ENV_VAR} placeholder instead of pasting it into the config.",
  },
  "unpinned-package": {
    id: "unpinned-package",
    title: "Unpinned package runners",
    severities: ["high", "medium"],
    summary:
      "Commands such as npx -y some-server, uvx, bunx or pnpm dlx that run a package without a fixed version, so a registry update can silently change what runs.",
    fix: "Pin the package to an exact version (for example package@1.2.3) so a registry update cannot silently change what runs.",
  },
  "shell-wrapper": {
    id: "shell-wrapper",
    title: "Shell wrappers",
    severities: ["high", "medium", "low"],
    summary:
      "Servers started through sh -c, bash -c, cmd /c or PowerShell -Command, which can hide extra commands, chained commands or download-and-run scripts inside one string.",
    fix: "Invoke the server binary directly with command and args instead of wrapping it in sh -c, bash -c or cmd /c.",
  },
  "broad-filesystem": {
    id: "broad-filesystem",
    title: "Broad filesystem access",
    severities: ["high", "medium"],
    summary:
      "Arguments, mounts or a working directory that expose the filesystem root, a whole drive, a home folder, or sensitive folders such as ~/.ssh, ~/.aws or /etc.",
    fix: "Restrict the path to the specific project folder the server needs rather than granting access to /, ~ or a sensitive directory.",
  },
  "insecure-remote-url": {
    id: "insecure-remote-url",
    title: "Insecure remote URLs",
    severities: ["high", "medium", "low"],
    summary:
      "Remote MCP endpoints that use plain http:// or ws:// outside this machine, carry a username or password in the URL, point at a raw public IP address, or use an unusual scheme.",
    fix: "Use an https:// endpoint and avoid embedding credentials directly in the URL.",
  },
  "dangerous-env": {
    id: "dangerous-env",
    title: "Dangerous environment variables",
    severities: ["high", "medium", "low"],
    summary:
      "Environment variables that change how a server process starts or what it trusts, such as NODE_OPTIONS, LD_PRELOAD, DYLD_INSERT_LIBRARIES, PYTHONPATH, NODE_TLS_REJECT_UNAUTHORIZED=0, GIT_SSH_COMMAND or PATH overrides.",
    fix: "Remove loader/runtime injection variables such as NODE_OPTIONS, LD_PRELOAD, DYLD_INSERT_LIBRARIES or NODE_TLS_REJECT_UNAUTHORIZED=0.",
  },
};

/** Rule IDs in the order the rules are listed in the registry. */
export const RULE_METADATA_IDS = Object.keys(RULE_METADATA) as RuleId[];

/** Looks up the metadata for a rule. */
export function getRuleMetadata(id: RuleId): RuleMetadata {
  return RULE_METADATA[id];
}

/** Formats a rule's severity range, for example "High to medium" or "High, medium or low". */
export function formatSeverityRange(severities: readonly Severity[]): string {
  const names = severities.map((s) => s[0].toUpperCase() + s.slice(1));
  if (names.length <= 1) return names[0] ?? "";
  if (names.length === 2) return `${names[0]} to ${names[1].toLowerCase()}`;
  return `${names[0]}, ${names.slice(1, -1).map((n) => n.toLowerCase()).join(", ")} or ${names[names.length - 1].toLowerCase()}`;
}
