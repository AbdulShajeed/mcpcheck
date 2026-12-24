"use client";

import type { ConfigFormat } from "@/lib/config/parse";
import type { AuditReport, RiskLevel, Severity } from "@/lib/rules/types";
import { SeverityBadge } from "@/components/severity-badge";

export type SeverityFilter = Severity | "all";

const FORMAT_LABELS: Record<ConfigFormat, string> = {
  mcpServers: "mcpServers (Cursor / Claude Desktop)",
  servers: "servers (VS Code mcp.json)",
  "mcp.servers": "mcp.servers (VS Code settings)",
};

const RISK_HEADLINES: Record<RiskLevel, string> = {
  high: "High-risk issues found",
  medium: "Medium-risk issues found",
  low: "Low-risk issues found",
  none: "No issues found",
};

const RISK_BANNER_STYLES: Record<RiskLevel, string> = {
  high: "border-red-500/30 bg-red-500/5 dark:border-red-400/25 dark:bg-red-500/10",
  medium:
    "border-amber-500/30 bg-amber-500/5 dark:border-amber-400/25 dark:bg-amber-500/10",
  low: "border-sky-500/30 bg-sky-500/5 dark:border-sky-400/25 dark:bg-sky-500/10",
  none: "border-emerald-500/30 bg-emerald-500/5 dark:border-emerald-400/25 dark:bg-emerald-500/10",
};

export interface AuditSummaryProps {
  report: AuditReport;
  activeSeverity: SeverityFilter;
  onSeverityChange: (next: SeverityFilter) => void;
}

export function AuditSummary({
  report,
  activeSeverity,
  onSeverityChange,
}: AuditSummaryProps) {
  const totalFindings = report.findings.length;
  const serverCount = report.servers.length;

  const visibleCount =
    activeSeverity === "all" ? totalFindings : report.counts[activeSeverity];

  const filterAnnouncement =
    activeSeverity === "all"
      ? "Showing all " + totalFindings + (totalFindings === 1 ? " finding." : " findings.")
      : "Showing " +
        visibleCount +
        " " +
        activeSeverity +
        "-severity " +
        (visibleCount === 1 ? "finding" : "findings") +
        ".";

  const filters: { id: SeverityFilter; label: string; count: number }[] = [
    { id: "all", label: "All", count: totalFindings },
    { id: "high", label: "High", count: report.counts.high },
    { id: "medium", label: "Medium", count: report.counts.medium },
    { id: "low", label: "Low", count: report.counts.low },
  ];

  return (
    <section
      aria-label="Audit summary"
      className={`rounded-2xl border p-5 ${RISK_BANNER_STYLES[report.risk]}`}
    >
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <div className="flex flex-wrap items-center gap-2.5">
            <SeverityBadge level={report.risk} size="md" />
            <h2 className="text-lg font-semibold tracking-tight">
              {RISK_HEADLINES[report.risk]}
            </h2>
          </div>
          <dl className="mt-3 flex flex-wrap gap-x-6 gap-y-1.5 text-sm text-zinc-600 dark:text-zinc-400">
            <div className="flex items-center gap-1.5">
              <dt className="font-medium text-zinc-800 dark:text-zinc-200">
                Format:
              </dt>
              <dd className="font-mono text-xs sm:text-sm">
                {FORMAT_LABELS[report.format]}
              </dd>
            </div>
            <div className="flex items-center gap-1.5">
              <dt className="font-medium text-zinc-800 dark:text-zinc-200">
                Servers:
              </dt>
              <dd>{serverCount}</dd>
            </div>
            <div className="flex items-center gap-1.5">
              <dt className="font-medium text-zinc-800 dark:text-zinc-200">
                Findings:
              </dt>
              <dd>{totalFindings}</dd>
            </div>
          </dl>
        </div>

        <div
          role="group"
          aria-label="Filter findings by severity"
          className="flex flex-wrap gap-2"
        >
          {filters.map((filter) => {
            const active = activeSeverity === filter.id;
            return (
              <button
                key={filter.id}
                type="button"
                aria-pressed={active}
                aria-label={
                  (filter.id === "all" ? "Show all findings" : "Show only " + filter.id + "-severity findings") +
                  ", " +
                  filter.count +
                  (filter.count === 1 ? " finding" : " findings")
                }
                onClick={() => onSeverityChange(filter.id)}
                className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1.5 text-xs font-medium transition ${
                  active
                    ? "border-indigo-600 bg-indigo-600 text-white dark:border-indigo-500 dark:bg-indigo-500"
                    : "border-zinc-300 bg-white/80 text-zinc-700 hover:border-zinc-400 hover:text-zinc-950 dark:border-zinc-700 dark:bg-zinc-900/80 dark:text-zinc-300 dark:hover:border-zinc-500 dark:hover:text-zinc-100"
                }`}
              >
                <span aria-hidden="true">{filter.label}</span>
                <span
                  aria-hidden="true"
                  className={`rounded-full px-1.5 py-0.5 text-[11px] tabular-nums ${
                    active
                      ? "bg-white/20 text-white"
                      : "bg-zinc-100 text-zinc-700 dark:bg-zinc-800 dark:text-zinc-300"
                  }`}
                >
                  {filter.count}
                </span>
              </button>
            );
          })}
        </div>
      </div>

      <p aria-live="polite" aria-atomic="true" className="sr-only">
        {filterAnnouncement}
      </p>

      {report.warnings.length > 0 && (
        <div
          role="status"
          className="mt-4 rounded-xl border border-amber-500/35 bg-amber-500/10 px-4 py-3 text-xs text-amber-900 dark:text-amber-200"
        >
          <p className="font-semibold">Parser notes</p>
          <ul className="mt-1 list-disc space-y-0.5 pl-4">
            {report.warnings.map((warning) => (
              <li key={warning}>{warning}</li>
            ))}
          </ul>
        </div>
      )}
    </section>
  );
}
