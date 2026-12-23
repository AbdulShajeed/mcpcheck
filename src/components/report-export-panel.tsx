"use client";

import { useEffect, useMemo, useState } from "react";
import {
  renderMarkdownReport,
  safeDownloadFilename,
} from "@/lib/export/markdown";
import type { HardenedReplacement } from "@/lib/harden/config";
import type { AuditReport } from "@/lib/rules/types";
import { copyText, downloadText } from "@/components/browser-files";

const BUTTON =
  "rounded-lg border border-zinc-300 bg-white px-3 py-1.5 text-xs font-medium text-zinc-800 transition hover:border-zinc-400 hover:bg-zinc-50 dark:border-zinc-700 dark:bg-zinc-900 dark:text-zinc-200 dark:hover:border-zinc-500 dark:hover:bg-zinc-800";

export interface ReportExportPanelProps {
  report: AuditReport;
  /** Replacements from the hardened config, listed as suggested variables. */
  replacements?: readonly HardenedReplacement[];
}

export function ReportExportPanel({ report, replacements = [] }: ReportExportPanelProps) {
  const [expanded, setExpanded] = useState(false);
  const [copied, setCopied] = useState(false);

  const markdown = useMemo(
    () => renderMarkdownReport(report, { replacements }),
    [report, replacements],
  );

  useEffect(() => {
    if (!copied) return;
    const timer = setTimeout(() => setCopied(false), 2000);
    return () => clearTimeout(timer);
  }, [copied]);

  async function handleCopy() {
    if (await copyText(markdown)) setCopied(true);
  }

  function handleDownload() {
    downloadText(safeDownloadFilename("mcpcheck-audit-report", "md"), markdown, "text/markdown");
  }

  const lineCount = markdown.trimEnd().split("\n").length;

  return (
    <section
      aria-labelledby="report-export-heading"
      className="rounded-2xl border border-zinc-200 bg-white p-5 dark:border-zinc-800 dark:bg-zinc-950/60"
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 id="report-export-heading" className="text-base font-semibold">
            Markdown audit report
          </h2>
          <p className="mt-0.5 text-xs text-zinc-600 dark:text-zinc-400">
            Overall risk, severity counts, warnings, per-server findings with masked evidence, and
            suggested variable names. Raw secrets are never included.
          </p>
        </div>
        <span className="rounded-md border border-zinc-200 bg-zinc-100 px-2 py-0.5 font-mono text-[11px] text-zinc-700 dark:border-zinc-800 dark:bg-zinc-900 dark:text-zinc-300">
          {lineCount} lines
        </span>
      </div>

      <div className="mt-3 flex flex-wrap gap-2">
        <button
          type="button"
          className={BUTTON}
          aria-expanded={expanded}
          aria-controls="report-markdown-preview"
          onClick={() => setExpanded((value) => !value)}
        >
          {expanded ? "Hide preview" : "Show preview"}
        </button>
        <button type="button" className={BUTTON} onClick={() => void handleCopy()}>
          {copied ? "Copied Markdown" : "Copy Markdown"}
        </button>
        <button type="button" className={BUTTON} onClick={handleDownload}>
          Download .md
        </button>
      </div>

      {expanded && (
        <pre
          id="report-markdown-preview"
          aria-label="Markdown report preview"
          className="mt-3 max-h-96 overflow-auto whitespace-pre-wrap break-words rounded-xl border border-zinc-200 bg-zinc-50/70 p-3 font-mono text-xs leading-relaxed text-zinc-900 dark:border-zinc-800 dark:bg-zinc-900/40 dark:text-zinc-100"
        >
          {markdown}
        </pre>
      )}

      <p aria-live="polite" className="sr-only">
        {copied ? "Markdown report copied" : ""}
      </p>
    </section>
  );
}
