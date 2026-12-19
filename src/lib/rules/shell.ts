import type { NormalizedServer } from "@/lib/config/parse";
import type { Finding, Severity } from "./types";

/** Removes a path, quotes and a Windows extension: "C:\\...\\cmd.exe" -> cmd. */
function baseName(command: string): string {
  const unquoted = command.trim().replace(/^["']|["']$/g, "");
  const last = unquoted.split(/[\\/]/).pop() ?? "";
  return last.toLowerCase().replace(/\.(?:exe|cmd|bat|com)$/, "");
}

const UNIX_SHELLS = new Set(["sh", "bash", "zsh", "dash", "ash", "ksh", "mksh", "fish"]);
const POWERSHELLS = new Set(["powershell", "pwsh"]);

// PowerShell accepts any prefix of -Command from -c upward, and of
// -EncodedCommand from -e upward.
const PS_COMMAND = /^-(?:c|co|com|comm|comma|comman|command)$/i;
const PS_ENCODED = /^-(?:e|en|enc|enco|encod|encode|encoded|encodedc\w*|ec)$/i;

interface ShellScript {
  /** How the shell call is described in messages. */
  label: string;
  /** Index in args of the script text, or -1 if it is missing. */
  index: number;
  encoded: boolean;
}

function findUnixScript(shell: string, args: string[]): ShellScript | null {
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === "--") return null;
    // Combined short flags such as -lc, -ic or -xc include -c.
    if (/^-[a-z]*c[a-z]*$/i.test(arg) || arg === "--command") {
      return { label: `${shell} ${arg}`, index: i + 1 < args.length ? i + 1 : -1, encoded: false };
    }
    if (!arg.startsWith("-") && !arg.startsWith("+")) return null; // a script file, not -c
  }
  return null;
}

function findCmdScript(args: string[]): ShellScript | null {
  for (let i = 0; i < args.length; i++) {
    const arg = args[i].toLowerCase();
    if (arg === "/c" || arg === "/k" || arg === "-c" || arg === "-k") {
      return { label: `cmd ${args[i]}`, index: i + 1 < args.length ? i + 1 : -1, encoded: false };
    }
  }
  return null;
}

function findPowerShellScript(shell: string, args: string[]): ShellScript | null {
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (PS_ENCODED.test(arg)) {
      return { label: `${shell} ${arg}`, index: i + 1 < args.length ? i + 1 : -1, encoded: true };
    }
    if (PS_COMMAND.test(arg)) {
      return { label: `${shell} ${arg}`, index: i + 1 < args.length ? i + 1 : -1, encoded: false };
    }
    // -File runs a script file; anything else before it is a plain flag.
    if (/^-f(?:ile)?$/i.test(arg)) return null;
  }
  return null;
}

function findShellScript(command: string, args: string[]): ShellScript | null {
  const name = baseName(command);
  if (UNIX_SHELLS.has(name)) return findUnixScript(name, args);
  if (name === "cmd") return findCmdScript(args);
  if (POWERSHELLS.has(name)) return findPowerShellScript(name, args);
  return null;
}

interface Metacharacter {
  label: string;
  pattern: RegExp;
}

// Operators that make a shell run more than one command or redirect data.
const CHAINING: Metacharacter[] = [
  { label: "&&", pattern: /&&/ },
  { label: "||", pattern: /\|\|/ },
  { label: "|", pattern: /(?<!\|)\|(?!\|)/ },
  { label: ";", pattern: /;/ },
  { label: "&", pattern: /(?<![&>])&(?![&>])/ },
  { label: "$(...)", pattern: /\$\(/ },
  { label: "backticks", pattern: /`/ },
  { label: ">", pattern: /(?<![-=])>(?![=])/ },
  { label: "a new line", pattern: /\r?\n\s*\S/ },
];

function findChaining(script: string): string[] {
  const found: string[] = [];
  let rest = script;
  for (const meta of CHAINING) {
    if (meta.pattern.test(rest)) {
      found.push(meta.label);
      // Remove matches so "|" inside "||" is not counted twice.
      rest = rest.replace(new RegExp(meta.pattern.source, "g"), " ");
    }
  }
  return found;
}

const DOWNLOAD_AND_RUN =
  /\b(?:curl|wget|iwr|invoke-webrequest|invoke-restmethod)\b[\s\S]*\|\s*(?:\S*[\\/])?(?:sh|bash|zsh|dash|iex|invoke-expression)\b|\b(?:iex|invoke-expression)\b|\bbase64\s+(?:-d|--decode|-D)\b|\beval\b/i;

function shorten(text: string): string {
  const oneLine = text.replace(/\s+/g, " ").trim();
  return oneLine.length > 120 ? `${oneLine.slice(0, 117)}...` : oneLine;
}

function finding(
  server: string,
  severity: Severity,
  location: string,
  message: string,
  evidence: string,
): Finding {
  return { rule: "shell-wrapper", severity, server, location, message, evidence: shorten(evidence) };
}

/**
 * Flags servers started through a shell that runs a command string: `sh -c`,
 * `bash -lc`, `cmd /c`, PowerShell `-Command` or `-EncodedCommand`. Inside a
 * shell string, chained commands (`&&`, `|`, `;`), downloads piped into a
 * shell, and shell operators hidden in other arguments are called out.
 */
export function detectShellWrappers(server: NormalizedServer): Finding[] {
  if (!server.command) return [];
  const findings: Finding[] = [];
  const script = findShellScript(server.command, server.args);

  if (script) {
    const location = script.index >= 0 ? `args[${script.index}]` : "command";
    const text = script.index >= 0 ? server.args[script.index] : "";

    if (script.encoded) {
      findings.push(
        finding(
          server.name,
          "high",
          location,
          `The server is started with ${script.label}, which runs a base64-encoded PowerShell script that is hard to read. Start the server program directly.`,
          text || script.label,
        ),
      );
    } else if (DOWNLOAD_AND_RUN.test(text)) {
      findings.push(
        finding(
          server.name,
          "high",
          location,
          `The ${script.label} command downloads code and runs it, or evaluates built text. Start the server program directly and install it from a trusted, pinned source.`,
          text,
        ),
      );
    } else {
      const chained = findChaining(text);
      if (chained.length > 0) {
        findings.push(
          finding(
            server.name,
            "high",
            location,
            `The ${script.label} command chains or redirects commands (${chained.join(", ")}), so more than the server itself runs. Start the server program directly.`,
            text,
          ),
        );
      } else {
        findings.push(
          finding(
            server.name,
            "medium",
            location,
            `The server is started through ${script.label}, which runs its argument as a shell command. Start the server program directly so nothing in the string is interpreted by a shell.`,
            text || script.label,
          ),
        );
      }
    }

    // Extra arguments after the script are $0, $1... and can carry operators.
    for (let i = script.index + 1; script.index >= 0 && i < server.args.length; i++) {
      const chained = findChaining(server.args[i]);
      if (chained.length > 0) {
        findings.push(
          finding(
            server.name,
            "high",
            `args[${i}]`,
            `This argument is passed to ${script.label} and contains shell operators (${chained.join(", ")}).`,
            server.args[i],
          ),
        );
      }
    }
    return findings;
  }

  // Not a shell, but the command or an argument still carries shell operators,
  // which run extra commands if something starts the server through a shell.
  const spots: { location: string; value: string }[] = [
    { location: "command", value: server.command },
    ...server.args.map((value, i) => ({ location: `args[${i}]`, value })),
  ];
  for (const spot of spots) {
    if (/^https?:\/\//i.test(spot.value)) continue; // URLs can contain & and ;
    const chained = findChaining(spot.value).filter((m) => m !== ">" && m !== "backticks");
    if (chained.length === 0) continue;
    findings.push(
      finding(
        server.name,
        "low",
        spot.location,
        `${spot.location === "command" ? "The command" : "This argument"} contains shell operators (${chained.join(", ")}). They do nothing when the server is started directly, but would run extra commands if a shell is involved.`,
        spot.value,
      ),
    );
  }
  return findings;
}
