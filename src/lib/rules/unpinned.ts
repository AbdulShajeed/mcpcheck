import type { NormalizedServer } from "@/lib/config/parse";
import type { Finding, Severity } from "./types";

type Ecosystem = "npm" | "python";

interface Runner {
  /** How the runner is named in messages. */
  label: string;
  ecosystem: Ecosystem;
  /** Runner flags that take a value, so the value is not read as the package. */
  flagsWithValue: Set<string>;
}

const NPM_VALUE_FLAGS = new Set([
  "-p",
  "--package",
  "-c",
  "--call",
  "--cache",
  "--userconfig",
  "--registry",
  "--node-options",
  "-w",
  "--workspace",
]);

const UV_VALUE_FLAGS = new Set([
  "--from",
  "--with",
  "--with-editable",
  "--with-requirements",
  "--python",
  "-p",
  "--index",
  "--index-url",
  "--extra-index-url",
  "--default-index",
  "--find-links",
  "-f",
  "--index-strategy",
  "--resolution",
  "--prerelease",
  "--constraints",
  "-c",
  "--overrides",
  "--cache-dir",
  "--directory",
  "--project",
  "--config-file",
  "--color",
  "--keyring-provider",
  "--link-mode",
  "--refresh-package",
  "--exclude-newer",
]);

/** Removes a path and a Windows extension: C:\\...\\npx.cmd -> npx. */
function baseName(command: string): string {
  const last = command.trim().split(/[\\/]/).pop() ?? "";
  return last.toLowerCase().replace(/\.(?:cmd|exe|bat|ps1)$/, "");
}

/**
 * Works out which package runner a server uses, and the arguments that follow
 * the runner name. Returns null when the command does not fetch a package.
 */
function findRunner(
  command: string,
  args: string[],
): { runner: Runner; rest: string[] } | null {
  const cmd = baseName(command);
  const first = args[0]?.toLowerCase();
  const second = args[1]?.toLowerCase();

  if (cmd === "npx") {
    return { runner: { label: "npx", ecosystem: "npm", flagsWithValue: NPM_VALUE_FLAGS }, rest: args };
  }
  if (cmd === "bunx") {
    return { runner: { label: "bunx", ecosystem: "npm", flagsWithValue: NPM_VALUE_FLAGS }, rest: args };
  }
  if (cmd === "bun" && first === "x") {
    return { runner: { label: "bun x", ecosystem: "npm", flagsWithValue: NPM_VALUE_FLAGS }, rest: args.slice(1) };
  }
  if (cmd === "npm" && (first === "exec" || first === "x")) {
    return { runner: { label: `npm ${first}`, ecosystem: "npm", flagsWithValue: NPM_VALUE_FLAGS }, rest: args.slice(1) };
  }
  if (cmd === "pnpm" && (first === "dlx" || first === "exec")) {
    return { runner: { label: `pnpm ${first}`, ecosystem: "npm", flagsWithValue: NPM_VALUE_FLAGS }, rest: args.slice(1) };
  }
  if (cmd === "yarn" && first === "dlx") {
    return { runner: { label: "yarn dlx", ecosystem: "npm", flagsWithValue: NPM_VALUE_FLAGS }, rest: args.slice(1) };
  }
  if (cmd === "uvx") {
    return { runner: { label: "uvx", ecosystem: "python", flagsWithValue: UV_VALUE_FLAGS }, rest: args };
  }
  if (cmd === "uv" && first === "tool" && second === "run") {
    return { runner: { label: "uv tool run", ecosystem: "python", flagsWithValue: UV_VALUE_FLAGS }, rest: args.slice(2) };
  }
  if (cmd === "uv" && first === "x") {
    return { runner: { label: "uv x", ecosystem: "python", flagsWithValue: UV_VALUE_FLAGS }, rest: args.slice(1) };
  }
  if (cmd === "pipx" && first === "run") {
    return { runner: { label: "pipx run", ecosystem: "python", flagsWithValue: UV_VALUE_FLAGS }, rest: args.slice(1) };
  }
  return null;
}

interface PackageSpec {
  /** Index in the server args of the argument that names the package. */
  index: number;
  spec: string;
}

/** Finds the package argument, skipping runner flags and `--` before it. */
function findPackage(rest: string[], args: string[], runner: Runner): PackageSpec | null {
  for (let i = 0; i < rest.length; i++) {
    const arg = rest[i];
    if (arg === "--") continue;
    if (arg.startsWith("-") && arg !== "-") {
      const eq = arg.indexOf("=");
      const flag = eq === -1 ? arg : arg.slice(0, eq);
      // npx --package pkg, uvx --from pkg: the value names the package.
      if (["-p", "--package", "--from"].includes(flag) && runner.flagsWithValue.has(flag)) {
        if (eq !== -1) return locate(args, arg.slice(eq + 1), arg);
        if (i + 1 < rest.length) return locate(args, rest[i + 1], rest[i + 1]);
        return null;
      }
      if (eq === -1 && runner.flagsWithValue.has(flag)) i++;
      continue;
    }
    return locate(args, arg, arg);
  }
  return null;
}

function locate(args: string[], spec: string, argText: string): PackageSpec {
  let index = args.indexOf(argText);
  if (index === -1) index = args.findIndex((a) => a.endsWith(spec));
  return { index, spec };
}

const EXACT_SEMVER = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const GIT_SHA = /^[0-9a-f]{40}$/i;

type PinState =
  | { pinned: true }
  | { pinned: false; reason: string; severity: Severity };

function judgeNpm(spec: string): PinState {
  // Local paths and tarballs do not come from the registry at run time.
  if (/^(?:\.{0,2}\/|~\/|file:)/.test(spec) || /\.tgz$/.test(spec)) return { pinned: true };
  if (/^(?:git\+|git:|github:|gitlab:|bitbucket:)|^[^@\s]+\/[^\s]+#/.test(spec)) {
    const ref = spec.includes("#") ? spec.slice(spec.lastIndexOf("#") + 1) : "";
    if (GIT_SHA.test(ref) || /^semver:/.test(ref)) return { pinned: true };
    return {
      pinned: false,
      reason: ref ? `installs from git ref "${ref}", which can move` : "installs from git without a fixed commit",
      severity: "medium",
    };
  }
  if (/^https?:\/\//.test(spec)) {
    return { pinned: false, reason: "installs from a URL", severity: "medium" };
  }

  const at = spec.startsWith("@") ? spec.indexOf("@", 1) : spec.indexOf("@");
  if (at === -1) {
    return { pinned: false, reason: "has no version, so the newest release is installed", severity: "high" };
  }
  const version = spec.slice(at + 1);
  if (EXACT_SEMVER.test(version)) return { pinned: true };
  if (/^(?:latest|next|beta|alpha|canary|rc|dev|nightly)$/i.test(version)) {
    return { pinned: false, reason: `uses the "${version}" tag, which moves to new releases`, severity: "high" };
  }
  return {
    pinned: false,
    reason: `uses the version range "${version}", which can resolve to newer releases`,
    severity: "medium",
  };
}

function judgePython(spec: string): PinState {
  if (/^(?:\.{0,2}\/|~\/)/.test(spec) || /\.(?:py|whl|tar\.gz|zip)$/.test(spec)) return { pinned: true };
  if (/^git\+/.test(spec)) {
    const ref = spec.includes("@") ? spec.slice(spec.lastIndexOf("@") + 1) : "";
    if (GIT_SHA.test(ref)) return { pinned: true };
    return {
      pinned: false,
      reason: ref ? `installs from git ref "${ref}", which can move` : "installs from git without a fixed commit",
      severity: "medium",
    };
  }
  const m = /^([A-Za-z0-9._-]+)(?:\[[^\]]*\])?\s*(.*)$/.exec(spec);
  const constraint = m?.[2]?.trim() ?? "";
  if (constraint === "" || constraint.startsWith("@")) {
    const at = spec.indexOf("@");
    if (at !== -1) {
      const version = spec.slice(at + 1);
      if (/^\d+(?:\.\d+)*(?:[A-Za-z0-9.+-]*)?$/.test(version)) return { pinned: true };
      return { pinned: false, reason: `uses "@${version}", which moves to new releases`, severity: "high" };
    }
    return { pinned: false, reason: "has no version, so the newest release is installed", severity: "high" };
  }
  if (/^===?\s*\d/.test(constraint) && !constraint.includes("*")) return { pinned: true };
  return {
    pinned: false,
    reason: `uses the version constraint "${constraint}", which can resolve to newer releases`,
    severity: "medium",
  };
}

function packageName(spec: string, ecosystem: Ecosystem): string {
  if (ecosystem === "npm") {
    const at = spec.startsWith("@") ? spec.indexOf("@", 1) : spec.indexOf("@");
    return at === -1 ? spec : spec.slice(0, at);
  }
  return spec.split(/(?:@|[=<>!~\[\s])/, 1)[0];
}

/**
 * Flags servers started through a package runner (npx, bunx, npm exec,
 * pnpm dlx, yarn dlx, uvx, uv tool run, pipx run) when the package has no
 * fixed version, so a different release could run next time.
 */
export function detectUnpinnedPackages(server: NormalizedServer): Finding[] {
  if (!server.command) return [];
  const found = findRunner(server.command, server.args);
  if (!found) return [];
  const pkg = findPackage(found.rest, server.args, found.runner);
  if (!pkg) return [];

  const state = found.runner.ecosystem === "npm" ? judgeNpm(pkg.spec) : judgePython(pkg.spec);
  if (state.pinned) return [];

  const name = packageName(pkg.spec, found.runner.ecosystem);
  const example =
    found.runner.ecosystem === "npm" ? `${name}@1.2.3` : `${name}==1.2.3`;
  return [
    {
      rule: "unpinned-package",
      severity: state.severity,
      server: server.name,
      location: pkg.index >= 0 ? `args[${pkg.index}]` : "args",
      message: `"${found.runner.label}" runs ${pkg.spec}, which ${state.reason}. Pin an exact version, for example ${example}.`,
      evidence: pkg.spec,
    },
  ];
}
