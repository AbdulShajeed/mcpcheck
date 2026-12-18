import Link from "next/link";

const REPO = "https://github.com/AbdulShajeed/mcpcheck";

export function SiteHeader() {
  return (
    <header className="mx-auto flex w-full max-w-5xl items-center justify-between px-6 py-5">
      <Link href="/" className="text-lg font-semibold tracking-tight">
        MCP<span className="text-indigo-500">Check</span>
      </Link>
      <nav aria-label="Main" className="flex gap-5 text-sm font-medium">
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
