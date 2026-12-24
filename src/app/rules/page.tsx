import type { Metadata } from "next";
import Link from "next/link";
import { SiteHeader } from "@/components/site-header";
import { SeverityBadge } from "@/components/severity-badge";
import {
  formatSeverityRange,
  RULE_METADATA,
  RULE_METADATA_IDS,
} from "@/lib/rules/metadata";

export const metadata: Metadata = {
  title: "Rules — MCPCheck",
  description:
    "Reference for every MCPCheck rule: its ID, the severities it can report, what it flags, and how to fix findings.",
};

export default function RulesPage() {
  return (
    <>
      <SiteHeader />
      <main
        id="main"
        tabIndex={-1}
        className="mx-auto w-full max-w-5xl flex-1 px-6 pb-20 pt-6 outline-none"
      >
        <div className="mb-8">
          <p className="text-xs font-semibold uppercase tracking-wide text-indigo-600 dark:text-indigo-400">
            Rule reference
          </p>
          <h1 className="mt-2 text-3xl font-semibold tracking-tight sm:text-4xl">
            What each rule checks
          </h1>
          <p className="mt-2 max-w-2xl text-sm text-zinc-600 dark:text-zinc-400 sm:text-base">
            MCPCheck runs {RULE_METADATA_IDS.length} rules on every server in a
            config. Each rule has a stable ID, which also appears in findings
            and reports.
          </p>
        </div>

        <nav aria-label="Jump to a rule" className="mb-8">
          <ul className="flex flex-wrap gap-2">
            {RULE_METADATA_IDS.map((id) => (
              <li key={id}>
                <a
                  href={"#" + id}
                  className="inline-flex rounded-full border border-zinc-300 px-3 py-1 font-mono text-xs text-zinc-700 hover:border-zinc-400 hover:text-zinc-950 dark:border-zinc-700 dark:text-zinc-300 dark:hover:border-zinc-500 dark:hover:text-zinc-100"
                >
                  {id}
                </a>
              </li>
            ))}
          </ul>
        </nav>

        <ol className="space-y-5">
          {RULE_METADATA_IDS.map((id) => {
            const rule = RULE_METADATA[id];
            return (
              <li key={id}>
                <article
                  id={id}
                  aria-labelledby={id + "-title"}
                  className="scroll-mt-6 rounded-2xl border border-zinc-200 p-5 dark:border-zinc-800"
                >
                  <div className="flex flex-wrap items-center gap-2">
                    <h2 id={id + "-title"} className="text-lg font-semibold tracking-tight">
                      {rule.title}
                    </h2>
                    <code className="rounded bg-zinc-100 px-1.5 py-0.5 font-mono text-xs text-zinc-700 dark:bg-zinc-800 dark:text-zinc-300">
                      {rule.id}
                    </code>
                  </div>

                  <dl className="mt-3 space-y-3 text-sm">
                    <div>
                      <dt className="font-medium text-zinc-800 dark:text-zinc-200">Severities</dt>
                      <dd className="mt-1 flex flex-wrap items-center gap-2">
                        {rule.severities.map((severity) => (
                          <SeverityBadge key={severity} level={severity} />
                        ))}
                        <span className="text-zinc-600 dark:text-zinc-400">
                          {formatSeverityRange(rule.severities)}
                        </span>
                      </dd>
                    </div>
                    <div>
                      <dt className="font-medium text-zinc-800 dark:text-zinc-200">What it flags</dt>
                      <dd className="mt-1 text-zinc-600 dark:text-zinc-400">{rule.summary}</dd>
                    </div>
                    <div>
                      <dt className="font-medium text-zinc-800 dark:text-zinc-200">How to fix it</dt>
                      <dd className="mt-1 text-zinc-600 dark:text-zinc-400">{rule.fix}</dd>
                    </div>
                  </dl>
                </article>
              </li>
            );
          })}
        </ol>

        <p className="mt-10 text-sm text-zinc-600 dark:text-zinc-400">
          Want to see these rules on your own config?{" "}
          <Link
            href="/check"
            className="font-medium text-indigo-600 underline underline-offset-4 hover:text-indigo-500 dark:text-indigo-400"
          >
            Open the /check workbench
          </Link>
          .
        </p>
      </main>
    </>
  );
}
