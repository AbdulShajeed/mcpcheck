import type { NormalizedServer } from "@/lib/config/parse";
import type { Finding, Severity } from "./types";

interface EnvSpot {
  location: string;
  name: string;
  value: string;
}

interface EnvMatch {
  severity: Severity;
  message: string;
}

const TRUTHY_OFF = new Set(["0", "false", "no", "off"]);

function isPlaceholder(value: string): boolean {
  return /^\$\{[^}]+\}$|^\$[A-Za-z_]\w*$|^%[A-Za-z_]\w*%$/.test(value.trim());
}

function judge(name: string, value: string): EnvMatch | null {
  const upper = name.toUpperCase();
  const v = value.trim();

  if (upper === "NODE_OPTIONS") {
    if (v === "") return null;
    const loads = /(?:^|\s)(?:--(?:require|import|loader|experimental-loader)|-r)(?:=|\s|$)/.test(v);
    return {
      severity: loads ? "high" : "medium",
      message: loads
        ? "NODE_OPTIONS loads extra code into every Node.js process with --require, --import or --loader, which can run code before the server starts. Remove it unless you know exactly what it loads."
        : "NODE_OPTIONS changes how every Node.js process starts. Check that each option is expected.",
    };
  }

  if (upper === "LD_PRELOAD" || upper === "LD_AUDIT") {
    if (v === "") return null;
    return {
      severity: "high",
      message: `${name} loads a shared library into the process before it starts, which can replace normal system calls. Remove it unless you know exactly what it loads.`,
    };
  }

  if (upper === "DYLD_INSERT_LIBRARIES" || upper === "DYLD_LIBRARY_PATH" || upper === "LD_LIBRARY_PATH") {
    if (v === "") return null;
    return {
      severity: upper === "DYLD_INSERT_LIBRARIES" ? "high" : "medium",
      message:
        upper === "DYLD_INSERT_LIBRARIES"
          ? "DYLD_INSERT_LIBRARIES loads extra libraries into the process on macOS before it starts. Remove it unless you know exactly what it loads."
          : `${name} changes where the process loads shared libraries from, so a different library could be loaded. Remove it unless it is needed.`,
    };
  }

  if (upper === "PYTHONPATH" || upper === "PYTHONSTARTUP" || upper === "PYTHONHOME") {
    if (v === "") return null;
    return {
      severity: upper === "PYTHONSTARTUP" ? "high" : "medium",
      message:
        upper === "PYTHONSTARTUP"
          ? "PYTHONSTARTUP runs a Python file every time the interpreter starts. Remove it unless you know what it runs."
          : `${name} changes where Python looks for modules or its standard library, so a different module could be imported. Remove it unless it is needed.`,
    };
  }

  if (upper === "NODE_TLS_REJECT_UNAUTHORIZED") {
    if (!TRUTHY_OFF.has(v.toLowerCase())) return null;
    return {
      severity: "high",
      message:
        "NODE_TLS_REJECT_UNAUTHORIZED is turned off, so Node.js accepts any TLS certificate and connections can be intercepted. Remove it and fix the certificate instead.",
    };
  }

  if (
    (upper === "PYTHONHTTPSVERIFY" && v === "0") ||
    (upper === "GIT_SSL_NO_VERIFY" && ["1", "true"].includes(v.toLowerCase())) ||
    (upper === "CURL_INSECURE")
  ) {
    return {
      severity: "high",
      message: `${name} turns off TLS certificate checks, so connections can be intercepted. Remove it and fix the certificate instead.`,
    };
  }

  if (upper === "GIT_SSH_COMMAND" || upper === "GIT_SSH" || upper === "GIT_PROXY_COMMAND") {
    if (v === "") return null;
    return {
      severity: "high",
      message: `${name} replaces the SSH command git runs, so it can run any program when the server talks to a git remote. Remove it unless you know exactly what it runs.`,
    };
  }

  if (upper === "PATH") {
    const entries = v.split(/[:;]/).map((e) => e.trim());
    const risky = entries.filter(
      (e) => e === "" || e === "." || e === "./" || /^\/tmp(?:\/|$)/.test(e) || /^\/(?:var\/)?tmp\b/.test(e) || e.startsWith("./"),
    );
    return {
      severity: risky.length > 0 ? "high" : "medium",
      message:
        risky.length > 0
          ? `PATH is overridden and includes ${risky.map((e) => (e === "" ? "an empty entry (the current folder)" : `"${e}"`)).join(", ")}, so a program in a writable folder could run instead of the real one.`
          : "PATH is overridden, which changes which programs the server runs when it starts commands by name. Check that every folder in it is trusted.",
    };
  }

  if ((upper === "NODE_EXTRA_CA_CERTS" || upper === "SSL_CERT_FILE") && v !== "" && !isPlaceholder(v)) {
    return {
      severity: "low",
      message: `${name} adds or replaces trusted certificate authorities. Check that the certificate file is one you trust.`,
    };
  }

  return null;
}

function collectSpots(server: NormalizedServer): EnvSpot[] {
  const spots: EnvSpot[] = Object.entries(server.env).map(([name, value]) => ({
    location: `env.${name}`,
    name,
    value,
  }));

  // docker run -e NAME=VALUE, and NAME=VALUE written as an argument.
  const args = server.args;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    const inline = /^([A-Za-z_]\w*)=(.*)$/.exec(arg);
    if (inline && judge(inline[1], inline[2]) !== null) {
      spots.push({ location: `args[${i}]`, name: inline[1], value: inline[2] });
      continue;
    }
    if (/^(?:-e|--env)$/.test(arg) && i + 1 < args.length) {
      const next = /^([A-Za-z_]\w*)=(.*)$/.exec(args[i + 1]);
      if (next) spots.push({ location: `args[${i + 1}]`, name: next[1], value: next[2] });
      i++;
      continue;
    }
    const nodeOption = /^--node-options=(.*)$/.exec(arg);
    if (nodeOption) spots.push({ location: `args[${i}]`, name: "NODE_OPTIONS", value: nodeOption[1] });
    if (arg === "--node-options" && i + 1 < args.length) {
      spots.push({ location: `args[${i + 1}]`, name: "NODE_OPTIONS", value: args[i + 1] });
      i++;
    }
  }
  return spots;
}

/**
 * Flags environment variables that change how a server process starts or
 * what it trusts: NODE_OPTIONS, LD_PRELOAD, DYLD_INSERT_LIBRARIES, PYTHONPATH,
 * NODE_TLS_REJECT_UNAUTHORIZED=0, GIT_SSH_COMMAND and PATH overrides, in `env`
 * or as docker `-e NAME=VALUE` arguments.
 */
export function detectDangerousEnv(server: NormalizedServer): Finding[] {
  const findings: Finding[] = [];
  for (const spot of collectSpots(server)) {
    const match = judge(spot.name, spot.value);
    if (!match) continue;
    findings.push({
      rule: "dangerous-env",
      severity: match.severity,
      server: server.name,
      location: spot.location,
      message: match.message,
      evidence: `${spot.name}=${spot.value}`,
    });
  }
  return findings;
}
