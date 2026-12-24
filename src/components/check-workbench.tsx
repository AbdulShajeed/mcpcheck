"use client";

import { useMemo, useState } from "react";
import { auditConfigText } from "@/lib/audit/run";
import type { ExampleConfig } from "@/lib/examples/samples";
import {
  AuditSummary,
  type SeverityFilter,
} from "@/components/audit-summary";
import { ConfigInput } from "@/components/config-input";
import { HardenedConfigPanel } from "@/components/hardened-config-panel";
import { ReportExportPanel } from "@/components/report-export-panel";
import { hardenConfigText } from "@/lib/harden/config";
import { ServerAuditCard } from "@/components/server-audit-card";

export function CheckWorkbench() {
  const [configText, setConfigText] = useState("");
  const [activeExampleId, setActiveExampleId] = useState<string | null>(null);
  const [severityFilter, setSeverityFilter] = useState<SeverityFilter>("all");
  // What the user last did, so the live region can announce clearing distinctly.
  const [lastAction, setLastAction] = useState<"edit" | "example" | "clear">("edit");

  const trimmed = configText.trim();
  const auditResult = useMemo(() => {
    if (trimmed === "") return null;
    return auditConfigText(configText);
  }, [configText, trimmed]);

  function handleChange(next: string) {
    setLastAction("edit");
    setConfigText(next);
    setActiveExampleId(null);
  }

  function handleSelectExample(example: ExampleConfig) {
    setLastAction("example");
    setConfigText(example.config);
    setActiveExampleId(example.id);
    setSeverityFilter("all");
  }

  function handleClear() {
    setLastAction("clear");
    setConfigText("");
    setActiveExampleId(null);
    setSeverityFilter("all");
  }

  const hardened = useMemo(() => {
    if (auditResult === null || !auditResult.ok) return null;
    const result = hardenConfigText(configText);
    return result.ok ? result.result : null;
  }, [auditResult, configText]);

  const hasParseError = auditResult !== null && !auditResult.ok;

  const announcement = useMemo(() => {
    if (auditResult === null) {
      return lastAction === "clear"
        ? "Config cleared. Paste or drop a config to run a new audit."
        : "";
    }
    if (!auditResult.ok) return "Could not parse the MCP config. " + auditResult.error;
    const { report } = auditResult;
    const servers = report.servers.length + (report.servers.length === 1 ? " server" : " servers");
    const findings =
      report.findings.length === 0
        ? "no findings"
        : report.findings.length +
          (report.findings.length === 1 ? " finding" : " findings") +
          " (" +
          report.counts.high +
          " high, " +
          report.counts.medium +
          " medium, " +
          report.counts.low +
          " low)";
    const risk = report.risk === "none" ? "no risk" : report.risk + " risk";
    return "Audit complete: " + servers + ", " + findings + ", overall " + risk + ".";
  }, [auditResult, lastAction]);

  return (
    <div className="space-y-6">
      <p role="status" aria-live="polite" aria-atomic="true" className="sr-only">
        {announcement}
      </p>
      <ConfigInput
        value={configText}
        onChange={handleChange}
        activeExampleId={activeExampleId}
        onSelectExample={handleSelectExample}
        onClear={handleClear}
        hasError={hasParseError}
      />

      {auditResult === null && (
        <section
          aria-label="Audit status"
          className="rounded-2xl border border-dashed border-zinc-300 p-8 text-center dark:border-zinc-800"
        >
          <p className="text-sm font-medium text-zinc-800 dark:text-zinc-200">
            Paste an MCP config above, drop a JSON file, or pick a labelled example to run a live audit.
          </p>
          <p className="mt-1.5 text-xs text-zinc-600 dark:text-zinc-400">
            Supports Cursor (<code className="font-mono">.cursor/mcp.json</code>), Claude Desktop (
            <code className="font-mono">claude_desktop_config.json</code>), and VS Code (
            <code className="font-mono">.vscode/mcp.json</code> or{" "}
            <code className="font-mono">mcp.servers</code>).
          </p>
        </section>
      )}

      {auditResult !== null && !auditResult.ok && (
        <section
          role="alert"
          aria-label="Config parse error"
          className="rounded-2xl border border-red-500/35 bg-red-500/5 p-5 dark:border-red-400/30 dark:bg-red-500/10"
        >
          <h2 className="text-sm font-semibold text-red-800 dark:text-red-300">
            Could not parse MCP config
          </h2>
          <p className="mt-1.5 text-sm text-red-700 dark:text-red-200">
            {auditResult.error}
          </p>
        </section>
      )}

      {auditResult !== null && auditResult.ok && (
        <div className="space-y-4">
          <AuditSummary
            report={auditResult.report}
            activeSeverity={severityFilter}
            onSeverityChange={setSeverityFilter}
          />

          {auditResult.report.servers.length === 0 ? (
            <section className="rounded-2xl border border-zinc-200 bg-white p-6 text-sm text-zinc-600 dark:border-zinc-800 dark:bg-zinc-950/60 dark:text-zinc-400">
              This config has no server entries to audit.
            </section>
          ) : (
            <section aria-labelledby="server-results-heading" className="space-y-4">
              <h2 id="server-results-heading" className="sr-only">
                Per-server audit results
              </h2>
              {auditResult.report.servers.map((serverAudit) => (
                <ServerAuditCard
                  key={serverAudit.name}
                  audit={serverAudit}
                  severityFilter={severityFilter}
                />
              ))}
            </section>
          )}

          <HardenedConfigPanel
            key={auditResult.report.format}
            configText={configText}
            format={auditResult.report.format}
          />

          <ReportExportPanel
            report={auditResult.report}
            replacements={hardened?.replacements ?? []}
          />
        </div>
      )}
    </div>
  );
}
