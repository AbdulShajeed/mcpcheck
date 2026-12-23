"use client";

import { useEffect, useMemo, useState } from "react";
import {
  defaultStyleFor,
  hardenConfigText,
  type PlaceholderStyle,
} from "@/lib/harden/config";
import type { ConfigFormat } from "@/lib/config/parse";
import { safeDownloadFilename } from "@/lib/export/markdown";
import { copyText, downloadText } from "@/components/browser-files";

const BUTTON =
  "rounded-lg border border-zinc-300 bg-white px-3 py-1.5 text-xs font-medium text-zinc-800 transition hover:border-zinc-400 hover:bg-zinc-50 disabled:cursor-not-allowed disabled:opacity-45 dark:border-zinc-700 dark:bg-zinc-900 dark:text-zinc-200 dark:hover:border-zinc-500 dark:hover:bg-zinc-800";

const STYLES: { id: PlaceholderStyle; label: string; hint: string }[] = [
  { id: "env-var", label: "${ENV_VAR}", hint: "Cursor, Claude Desktop and most clients" },
  { id: "vscode-env", label: "${env:VAR}", hint: "VS Code" },
];

type CopyTarget = "json" | "env" | null;

export interface HardenedConfigPanelProps {
  /** The original config text that was audited successfully. */
  configText: string;
  format: ConfigFormat;
}

export function HardenedConfigPanel({ configText, format }: HardenedConfigPanelProps) {
  const [style, setStyle] = useState<PlaceholderStyle>(() => defaultStyleFor(format));
  const [copied, setCopied] = useState<CopyTarget>(null);

  // Pick the placeholder syntax that matches the detected format whenever a new config is loaded.
  const [lastFormat, setLastFormat] = useState(format);
  if (format !== lastFormat) {
    setLastFormat(format);
    setStyle(defaultStyleFor(format));
  }

  const hardened = useMemo(() => hardenConfigText(configText, { style }), [configText, style]);

  useEffect(() => {
    if (!copied) return;
    const timer = setTimeout(() => setCopied(null), 2000);
    return () => clearTimeout(timer);
  }, [copied]);

  if (!hardened.ok) return null;
  const { json, replacements, envExample, envVars } = hardened.result;

  async function handleCopy(target: Exclude<CopyTarget, null>, text: string) {
    if (await copyText(text)) setCopied(target);
  }

  return (
    <section
      aria-labelledby="hardened-config-heading"
      className="rounded-2xl border border-zinc-200 bg-white p-5 dark:border-zinc-800 dark:bg-zinc-950/60"
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 id="hardened-config-heading" className="text-base font-semibold">
            Hardened config
          </h2>
          <p className="mt-0.5 text-xs text-zinc-600 dark:text-zinc-400">
            A copy of your config with hardcoded secrets replaced by environment variable placeholders.
            Generated locally; nothing is uploaded.
          </p>
        </div>
        <div
          role="radiogroup"
          aria-label="Placeholder syntax"
          className="inline-flex rounded-lg border border-zinc-200 bg-zinc-50 p-0.5 dark:border-zinc-800 dark:bg-zinc-900"
        >
          {STYLES.map((option) => {
            const active = style === option.id;
            return (
              <button
                key={option.id}
                type="button"
                role="radio"
                aria-checked={active}
                title={option.hint}
                onClick={() => setStyle(option.id)}
                className={
                  "rounded-md px-2.5 py-1 font-mono text-xs transition " +
                  (active
                    ? "bg-indigo-600 text-white dark:bg-indigo-500"
                    : "text-zinc-700 hover:text-zinc-950 dark:text-zinc-300 dark:hover:text-zinc-100")
                }
              >
                {option.label}
              </button>
            );
          })}
        </div>
      </div>

      {replacements.length === 0 ? (
        <p className="mt-4 rounded-xl border border-emerald-500/25 bg-emerald-500/5 px-3.5 py-2.5 text-sm text-emerald-800 dark:text-emerald-300">
          No hardcoded secrets found, so the config needs no secret replacements.
        </p>
      ) : (
        <div className="mt-4">
          <p className="text-xs font-medium text-zinc-700 dark:text-zinc-300">
            {replacements.length} {replacements.length === 1 ? "secret" : "secrets"} replaced with{" "}
            {envVars.length} {envVars.length === 1 ? "variable" : "variables"}
          </p>
          <ul className="mt-2 space-y-1.5">
            {replacements.map((r, index) => (
              <li
                key={r.server + "|" + r.location + "|" + index}
                className="flex flex-wrap items-center gap-x-2 gap-y-1 rounded-lg border border-zinc-200 bg-zinc-50/70 px-3 py-1.5 font-mono text-xs dark:border-zinc-800 dark:bg-zinc-900/40"
              >
                <span className="text-zinc-800 dark:text-zinc-200">{r.server}</span>
                <span className="text-zinc-500 dark:text-zinc-400">{r.location}</span>
                <span aria-hidden="true" className="text-zinc-400">→</span>
                <code className="rounded bg-zinc-200/70 px-1.5 py-0.5 text-zinc-800 dark:bg-zinc-800 dark:text-zinc-200">
                  {r.placeholder}
                </code>
              </li>
            ))}
          </ul>
        </div>
      )}

      <label htmlFor="hardened-config-preview" className="mt-4 block text-xs font-medium text-zinc-700 dark:text-zinc-300">
        Preview
      </label>
      <textarea
        id="hardened-config-preview"
        readOnly
        value={json}
        rows={10}
        spellCheck={false}
        className="mt-1.5 block w-full resize-y rounded-xl border border-zinc-200 bg-zinc-50/70 p-3 font-mono text-xs leading-relaxed text-zinc-900 focus:outline-none dark:border-zinc-800 dark:bg-zinc-900/40 dark:text-zinc-100"
      />

      <div className="mt-3 flex flex-wrap gap-2">
        <button type="button" className={BUTTON} onClick={() => void handleCopy("json", json)}>
          {copied === "json" ? "Copied JSON" : "Copy JSON"}
        </button>
        <button
          type="button"
          className={BUTTON}
          onClick={() => downloadText(safeDownloadFilename("mcp.hardened", "json"), json, "application/json")}
        >
          Download hardened .json
        </button>
        <button
          type="button"
          className={BUTTON}
          disabled={envExample === ""}
          onClick={() => void handleCopy("env", envExample)}
        >
          {copied === "env" ? "Copied .env.example" : "Copy .env.example"}
        </button>
      </div>

      {envExample !== "" && (
        <details className="mt-3">
          <summary className="cursor-pointer text-xs font-medium text-zinc-700 dark:text-zinc-300">
            Show .env.example
          </summary>
          <pre className="mt-2 overflow-x-auto rounded-xl border border-zinc-200 bg-zinc-50/70 p-3 font-mono text-xs dark:border-zinc-800 dark:bg-zinc-900/40">
            {envExample}
          </pre>
        </details>
      )}

      <p aria-live="polite" className="sr-only">
        {copied === "json" ? "Hardened JSON copied" : copied === "env" ? ".env.example copied" : ""}
      </p>
    </section>
  );
}
