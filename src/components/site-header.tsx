import Link from "next/link";

const REPO = "https://github.com/AbdulShajeed/mcpcheck";

export function SiteHeader() {
  return (
    <header className="mx-auto flex w-full max-w-5xl items-center justify-between px-6 py-5">
      <Link href="/" className="text-lg font-semibold tracking-tight">
        MCP<span className="text-indigo-500">Check</span>
      </Link>
      <nav aria-label="Main" className="flex items-center gap-5 text-sm font-medium">
        <Link
          href="/check"
          className="text-zinc-700 hover:text-zinc-950 dark:text-zinc-300 dark:hover:text-zinc-100"
        >
          Check a config
        </Link>
        <Link
          href="/rules"
          className="text-zinc-700 hover:text-zinc-950 dark:text-zinc-300 dark:hover:text-zinc-100"
        >
          Rules
        </Link>
        <a
          href={REPO}
          className="text-zinc-600 hover:text-zinc-900 dark:text-zinc-400 dark:hover:text-zinc-100"
        >
          GitHub
        </a>
      </nav>
    </header>
  );
}
