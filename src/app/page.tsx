import Link from "next/link";
import { SiteHeader } from "@/components/site-header";

const CHECKS = [
  {
    title: "Hardcoded secrets",
    body: "API keys and tokens pasted straight into env, headers or command arguments end up in git, screenshots and shared snippets.",
  },
  {
    title: "Unpinned package runners",
    body: "Commands like npx -y some-server, uvx or bunx without a fixed version run whatever the registry serves at that moment.",
  },
  {
    title: "Shell wrappers",
    body: "Servers started through sh -c, bash -c or cmd /c can hide extra commands inside one string.",
  },
  {
    title: "Broad filesystem access",
    body: "A filesystem server pointed at / or your home folder can read and change far more than the project needs.",
  },
  {
    title: "Plain HTTP remote servers",
    body: "A remote MCP server on http:// sends your requests, and any token in them, without encryption.",
  },
  {
    title: "Dangerous environment variables",
    body: "Values like NODE_OPTIONS or LD_PRELOAD can load extra code into the server process when it starts.",
  },
];

const FORMATS = [
  {
    name: "Cursor",
    file: ".cursor/mcp.json",
    key: "mcpServers",
  },
  {
    name: "Claude Desktop",
    file: "claude_desktop_config.json",
    key: "mcpServers",
  },
  {
    name: "VS Code",
    file: ".vscode/mcp.json",
    key: "servers",
  },
];

export default function Home() {
  return (
    <>
      <SiteHeader />
      <main
        id="main"
        tabIndex={-1}
        className="mx-auto w-full max-w-5xl flex-1 px-6 pb-20 outline-none"
      >
        <section className="py-16 sm:py-24">
          <p className="text-sm font-semibold uppercase tracking-wide text-indigo-600 dark:text-indigo-400">
            Check before you connect
          </p>
          <h1 className="mt-3 max-w-3xl text-4xl font-semibold tracking-tight sm:text-6xl">
            Audit an MCP server config before you paste it in.
          </h1>
          <p className="mt-6 max-w-2xl text-lg text-zinc-600 dark:text-zinc-400">
            MCP configs tell AI apps which tool servers to start and how. They
            are often copied from READMEs and shared snippets, and can carry
            hardcoded API keys, unpinned package installs or overly broad
            access. MCPCheck reads a config and explains each risk in plain
            English, server by server.
          </p>
          <div className="mt-8 flex flex-wrap items-center gap-3">
            <Link
              href="/check"
              className="inline-flex items-center justify-center rounded-full bg-indigo-600 px-6 py-3 text-sm font-semibold text-white transition hover:bg-indigo-500 dark:bg-indigo-500 dark:hover:bg-indigo-400"
            >
              Check a config
            </Link>
            <a
              href="#checks"
              className="inline-flex items-center justify-center rounded-full border border-zinc-300 px-5 py-3 text-sm font-medium text-zinc-700 transition hover:border-zinc-400 hover:text-zinc-950 dark:border-zinc-700 dark:text-zinc-300 dark:hover:border-zinc-500 dark:hover:text-zinc-100"
            >
              See what it checks
            </a>
          </div>
          <p className="mt-6 max-w-2xl rounded-xl border border-indigo-500/30 bg-indigo-500/5 p-4 text-sm text-zinc-700 dark:text-zinc-300">
            Everything runs in your browser. The config you check is never
            uploaded or stored on a server, and MCPCheck never starts or
            connects to any MCP server.
          </p>
        </section>

        <section aria-labelledby="checks">
          <h2 id="checks" className="text-2xl font-semibold tracking-tight">
            What MCPCheck looks for
          </h2>
          <ul className="mt-6 grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
            {CHECKS.map((c) => (
              <li
                key={c.title}
                className="rounded-2xl border border-zinc-200 p-5 dark:border-zinc-800"
              >
                <h3 className="font-semibold">{c.title}</h3>
                <p className="mt-2 text-sm text-zinc-600 dark:text-zinc-400">
                  {c.body}
                </p>
              </li>
            ))}
          </ul>
        </section>

        <section aria-labelledby="formats" className="mt-20">
          <h2 id="formats" className="text-2xl font-semibold tracking-tight">
            Config formats it reads
          </h2>
          <ul className="mt-6 grid gap-4 sm:grid-cols-3">
            {FORMATS.map((f) => (
              <li
                key={f.name}
                className="rounded-2xl border border-zinc-200 p-5 dark:border-zinc-800"
              >
                <h3 className="font-semibold">{f.name}</h3>
                <p className="mt-2 font-mono text-sm text-zinc-600 dark:text-zinc-400">
                  {f.file}
                </p>
                <p className="mt-1 text-sm text-zinc-600 dark:text-zinc-400">
                  Servers under <code className="font-mono">{f.key}</code>
                </p>
              </li>
            ))}
          </ul>
        </section>

        <section aria-labelledby="status" className="mt-20">
          <h2 id="status" className="text-2xl font-semibold tracking-tight">
            Status
          </h2>
          <p className="mt-4 max-w-2xl text-zinc-600 dark:text-zinc-400">
            All six security checks and the browser-only{" "}
            <Link
              href="/check"
              className="font-medium text-indigo-600 underline underline-offset-4 hover:text-indigo-500 dark:text-indigo-400"
            >
              /check workbench
            </Link>{" "}
            are live. Hardened config export and Markdown audit reports come
            next.
          </p>
        </section>
      </main>
    </>
  );
}
