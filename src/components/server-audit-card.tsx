import { RULES } from "@/lib/audit/run";
import type { RuleId, ServerAudit } from "@/lib/rules/types";
import type { SeverityFilter } from "@/components/audit-summary";
import { SeverityBadge } from "@/components/severity-badge";

const RULE_TITLES: Record<RuleId, string> = Object.fromEntries(
  RULES.map((r) => [r.id, r.title]),
) as Record<RuleId, string>;

const FIX_GUIDANCE: Record<RuleId, string> = {
  "hardcoded-secret":
    "Move the secret to your environment or secret manager and reference it with a ${ENV_VAR} placeholder instead of pasting it into the config.",
  "unpinned-package":
    "Pin the package to an exact version (for example package@1.2.3) so a registry update cannot silently change what runs.",
  "shell-wrapper":
    "Invoke the server binary directly with command and args instead of wrapping it in sh -c, bash -c or cmd /c.",
  "broad-filesystem":
    "Restrict the path to the specific project folder the server needs rather than granting access to /, ~ or a sensitive directory.",
  "insecure-remote-url":
    "Use an https:// endpoint and avoid embedding credentials directly in the URL.",
  "dangerous-env":
    "Remove loader/runtime injection variables such as NODE_OPTIONS, LD_PRELOAD, DYLD_INSERT_LIBRARIES or NODE_TLS_REJECT_UNAUTHORIZED=0.",
};

function describeServerTarget(audit: ServerAudit): string | null {
  const { server } = audit;
  if (server.url) {
    try {
      const parsed = new URL(server.url);
      if (parsed.username || parsed.password) {
        parsed.username = "***";
        parsed.password = "***";
        return parsed.toString();
      }
      return server.url;
    } catch {
      return server.url;
    }
  }
  if (server.command) {
    const parts = [server.command, ...server.args];
    const joined = parts.join(" ");
    return joined.length > 120 ? `${joined.slice(0, 117)}...` : joined;
  }
  return null;
}

export interface ServerAuditCardProps {
  audit: ServerAudit;
  severityFilter: SeverityFilter;
}

export function ServerAuditCard({
  audit,
  severityFilter,
}: ServerAuditCardProps) {
  const visibleFindings =
    severityFilter === "all"
      ? audit.findings
      : audit.findings.filter((f) => f.severity === severityFilter);

  const target = describeServerTarget(audit);
  const envCount = Object.keys(audit.server.env).length;
  const headerCount = Object.keys(audit.server.headers).length;

  return (
    <article className="rounded-2xl border border-zinc-200 bg-white p-5 dark:border-zinc-800 dark:bg-zinc-950/60">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <h3 className="font-mono text-base font-semibold tracking-tight">
              {audit.name}
            </h3>
            <span className="rounded-md border border-zinc-200 bg-zinc-100 px-2 py-0.5 font-mono text-[11px] text-zinc-700 dark:border-zinc-800 dark:bg-zinc-900 dark:text-zinc-300">
              {audit.server.transport}
            </span>
            {envCount > 0 && (
              <span className="text-xs text-zinc-500 dark:text-zinc-400">
                {envCount} env {envCount === 1 ? "var" : "vars"}
              </span>
            )}
            {headerCount > 0 && (
              <span className="text-xs text-zinc-500 dark:text-zinc-400">
                {headerCount} {headerCount === 1 ? "header" : "headers"}
              </span>
            )}
          </div>
          {target && (
            <p className="mt-1.5 break-all font-mono text-xs text-zinc-600 dark:text-zinc-400">
              {target}
            </p>
          )}
        </div>
        <SeverityBadge level={audit.risk} />
      </header>

      {audit.findings.length === 0 ? (
        <p className="mt-4 rounded-xl border border-emerald-500/25 bg-emerald-500/5 px-3.5 py-2.5 text-sm text-emerald-800 dark:text-emerald-300">
          No issues flagged for this server.
        </p>
      ) : visibleFindings.length === 0 ? (
        <p className="mt-4 rounded-xl border border-zinc-200 bg-zinc-50 px-3.5 py-2.5 text-sm text-zinc-600 dark:border-zinc-800 dark:bg-zinc-900/50 dark:text-zinc-400">
          No {severityFilter}-severity findings on this server ({audit.findings.length}{" "}
          other {audit.findings.length === 1 ? "finding" : "findings"} hidden by filter).
        </p>
      ) : (
        <ul className="mt-4 space-y-3">
          {visibleFindings.map((finding, index) => (
            <li
              key={`${finding.rule}-${finding.location}-${index}`}
              className="rounded-xl border border-zinc-200 bg-zinc-50/70 p-4 dark:border-zinc-800 dark:bg-zinc-900/40"
            >
              <div className="flex flex-wrap items-center gap-2">
                <SeverityBadge level={finding.severity} />
                <span className="text-sm font-semibold">
                  {RULE_TITLES[finding.rule]}
                </span>
                <code className="rounded bg-zinc-200/70 px-1.5 py-0.5 font-mono text-xs text-zinc-800 dark:bg-zinc-800 dark:text-zinc-200">
                  {finding.location}
                </code>
              </div>

              <p className="mt-2 text-sm text-zinc-700 dark:text-zinc-300">
                {finding.message}
              </p>

              {finding.evidence && (
                <p className="mt-2 font-mono text-xs text-zinc-600 dark:text-zinc-400">
                  <span className="font-sans font-medium text-zinc-700 dark:text-zinc-300">
                    Matched:{" "}
                  </span>
                  <code className="break-all rounded bg-zinc-200/60 px-1.5 py-0.5 dark:bg-zinc-800/80">
                    {finding.evidence}
                  </code>
                </p>
              )}

              <p className="mt-2.5 border-t border-zinc-200/80 pt-2.5 text-xs text-zinc-600 dark:border-zinc-800 dark:text-zinc-400">
                <span className="font-semibold text-zinc-800 dark:text-zinc-200">
                  Suggested fix:{" "}
                </span>
                {FIX_GUIDANCE[finding.rule]}
              </p>
            </li>
          ))}
        </ul>
      )}
    </article>
  );
}
