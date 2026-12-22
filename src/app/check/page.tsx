import type { Metadata } from "next";
import { CheckWorkbench } from "@/components/check-workbench";
import { SiteHeader } from "@/components/site-header";

export const metadata: Metadata = {
  title: "Check a config — MCPCheck",
  description:
    "Paste or drop an MCP server config to audit it for hardcoded secrets, unpinned packages, shell wrappers, broad paths, plain HTTP URLs, and dangerous environment variables.",
};

export default function CheckPage() {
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
            Browser-only audit
          </p>
          <h1 className="mt-2 text-3xl font-semibold tracking-tight sm:text-4xl">
            Check an MCP config
          </h1>
          <p className="mt-2 max-w-2xl text-sm text-zinc-600 dark:text-zinc-400 sm:text-base">
            Paste or drop a Cursor, Claude Desktop, or VS Code MCP config to see
            risks server by server. Nothing is uploaded, and MCPCheck never
            starts or connects to any server.
          </p>
        </div>

        <CheckWorkbench />
      </main>
    </>
  );
}
