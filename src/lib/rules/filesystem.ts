import type { NormalizedServer } from "@/lib/config/parse";
import type { Finding, Severity } from "./types";

interface PathSpot {
  location: string;
  value: string;
}

// Flags whose value is a folder the server may read or write.
const PATH_FLAGS =
  /^--?(?:dir|dirs|directory|directories|root|roots|path|paths|folder|folders|workspace|workspaces|allowed[_-]?director(?:y|ies)|allowed[_-]?paths?|base[_-]?dir|data[_-]?dir|home)$/i;

/** Normalizes a path for comparison: backslashes to slashes, no trailing slash or /., lower case. */
function normalizePath(value: string): string {
  let p = value.trim().replace(/^["']|["']$/g, "");
  // file:///C:/... and file:///home/... URLs
  const fileUrl = /^file:\/\/(.*)$/i.exec(p);
  if (fileUrl) {
    // A stray "%" makes decodeURIComponent throw; keep the raw text in that case.
    try {
      p = decodeURIComponent(fileUrl[1]);
    } catch {
      p = fileUrl[1];
    }
    if (/^\/[A-Za-z]:/.test(p)) p = p.slice(1);
  }
  p = p.replace(/\\/g, "/");
  p = p.replace(/(?:\/\.)+$/, ""); // trailing /.
  while (p.length > 1 && p.endsWith("/") && !/^[A-Za-z]:\/$/.test(p)) p = p.slice(0, -1);
  if (p === "") p = value.trim().startsWith("/") ? "/" : p;
  // Compare case-insensitively: Windows and macOS paths ignore case.
  return p.toLowerCase();
}

interface PathMatch {
  severity: Severity;
  reason: string;
  advice: string;
}

const NARROW = "Point the server at the specific project folder it needs instead.";

// Whole drives, the filesystem root and the home folder.
const ROOT_PATHS: [RegExp, string][] = [
  [/^\/$/, "the root of the filesystem (/)"],
  [/^[a-z]:\/?$/, "a whole drive"],
  [/^~$/, "the home folder (~)"],
  [/^\$(?:home|\{home\})$/, "the home folder ($HOME)"],
  [/^%(?:userprofile|homepath)%$/, "the home folder"],
  [/^\$\{?(?:userprofile|homepath)\}?$/, "the home folder"],
  [/^~\/$|^~\/\.\.$/, "the home folder (~)"],
];

// A user's home folder written out: /home/me, /Users/me, C:/Users/me.
const USER_HOME = /^(?:\/home\/[^/]+|\/users\/[^/]+|\/root|[a-z]:\/users\/[^/]+)$/;

// Folders that hold every user's home folder.
const ALL_HOMES = /^(?:\/home|\/users|[a-z]:\/users)$/;

// Sensitive folders and files inside the home folder or system.
const SENSITIVE: [RegExp, string][] = [
  [/(?:^|\/)\.ssh(?:\/|$)/, "SSH keys"],
  [/(?:^|\/)\.aws(?:\/|$)/, "AWS credentials"],
  [/(?:^|\/)\.gnupg(?:\/|$)/, "GnuPG keys"],
  [/(?:^|\/)\.kube(?:\/|$)/, "Kubernetes credentials"],
  [/(?:^|\/)\.docker\/config\.json$/, "Docker registry credentials"],
  [/(?:^|\/)\.config\/gh(?:\/|$)/, "GitHub CLI credentials"],
  [/(?:^|\/)\.(?:npmrc|pypirc|netrc|git-credentials)$/, "stored credentials"],
  [/^(?:~|\$home|\$\{home\}|%(?:userprofile|homepath)%|\/home\/[^/]+|\/users\/[^/]+|[a-z]:\/users\/[^/]+)\/\.config$/, "app configuration, including stored tokens"],
  [/^\/etc(?:\/|$)/, "system configuration"],
  [/^\/(?:proc|sys)(?:\/|$)/, "kernel and process information"],
  [/^\/var\/run\/docker\.sock$|^\/run\/docker\.sock$/, "the Docker socket, which gives control of the host"],
];

function classify(raw: string): PathMatch | null {
  const p = normalizePath(raw);
  if (p === "") return null;

  for (const [pattern, what] of ROOT_PATHS) {
    if (pattern.test(p)) {
      return { severity: "high", reason: `gives access to ${what}`, advice: NARROW };
    }
  }
  for (const [pattern, what] of SENSITIVE) {
    if (pattern.test(p)) {
      return {
        severity: "high",
        reason: `points at a sensitive location that holds ${what}`,
        advice: "Remove this path unless the server truly needs it.",
      };
    }
  }
  if (ALL_HOMES.test(p)) {
    return { severity: "high", reason: "gives access to every user's home folder", advice: NARROW };
  }
  if (USER_HOME.test(p)) {
    return {
      severity: "medium",
      reason: "gives access to a whole home folder, including hidden config and credential files",
      advice: NARROW,
    };
  }
  return null;
}

function looksLikePath(value: string): boolean {
  return /^(?:\/|~|\$|%|\.{1,2}[\\/]|[A-Za-z]:[\\/]|file:\/\/)/.test(value.trim().replace(/^["']/, ""));
}

function collectSpots(server: NormalizedServer): PathSpot[] {
  const spots: PathSpot[] = [];
  const args = server.args;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    const eq = /^(--?[\w-]+)=(.*)$/.exec(arg);
    if (eq && PATH_FLAGS.test(eq[1])) {
      spots.push({ location: `args[${i}]`, value: eq[2] });
      continue;
    }
    if (PATH_FLAGS.test(arg) && i + 1 < args.length) {
      spots.push({ location: `args[${i + 1}]`, value: args[i + 1] });
      i++;
      continue;
    }
    // A docker volume mount: -v /:/host or --volume=$HOME:/root
    const mount = /^(?:-v|--volume|--mount)(?:=(.*))?$/.exec(arg);
    if (mount) {
      const spec = mount[1] ?? args[i + 1];
      if (spec) {
        const host = /^type=bind,.*?(?:source|src)=([^,]+)/i.exec(spec)?.[1] ?? spec.split(":")[0];
        spots.push({ location: mount[1] !== undefined ? `args[${i}]` : `args[${i + 1}]`, value: host });
        if (mount[1] === undefined) i++;
      }
      continue;
    }
    if (looksLikePath(arg)) spots.push({ location: `args[${i}]`, value: arg });
  }
  if (server.cwd) spots.push({ location: "cwd", value: server.cwd });
  return spots;
}

/**
 * Flags servers whose arguments or working directory expose the filesystem
 * root, a whole drive, a home folder, or sensitive folders such as ~/.ssh,
 * ~/.aws, ~/.gnupg, ~/.kube or /etc.
 */
export function detectBroadFilesystem(server: NormalizedServer): Finding[] {
  const findings: Finding[] = [];
  const seen = new Set<string>();
  for (const spot of collectSpots(server)) {
    const match = classify(spot.value);
    if (!match) continue;
    const key = `${spot.location}|${spot.value}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const where = spot.location === "cwd" ? "The working directory" : spot.location;
    findings.push({
      rule: "broad-filesystem",
      severity: match.severity,
      server: server.name,
      location: spot.location,
      message: `${where} ${match.reason}. ${match.advice}`,
      evidence: spot.value.trim(),
    });
  }
  return findings;
}
