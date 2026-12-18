import type { NormalizedServer } from "@/lib/config/parse";
import type { Finding, Severity } from "./types";

interface TokenPattern {
  kind: string;
  pattern: RegExp;
}

// Known token shapes from common providers. Each needs a distinctive prefix
// and enough length that ordinary words and paths do not match.
const TOKEN_PATTERNS: TokenPattern[] = [
  { kind: "Anthropic API key", pattern: /\bsk-ant-[A-Za-z0-9_-]{20,}/ },
  { kind: "OpenAI API key", pattern: /\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}/ },
  { kind: "GitHub token", pattern: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}/ },
  { kind: "GitHub fine-grained token", pattern: /\bgithub_pat_[A-Za-z0-9_]{22,}/ },
  { kind: "GitLab token", pattern: /\bglpat-[A-Za-z0-9_-]{20,}/ },
  { kind: "Slack token", pattern: /\bxox[abprs]-[A-Za-z0-9-]{10,}/ },
  { kind: "Slack webhook", pattern: /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]+/ },
  { kind: "AWS access key ID", pattern: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/ },
  { kind: "Google API key", pattern: /\bAIza[0-9A-Za-z_-]{35}\b/ },
  { kind: "Stripe secret key", pattern: /\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}/ },
  { kind: "npm access token", pattern: /\bnpm_[A-Za-z0-9]{36}\b/ },
  { kind: "Hugging Face token", pattern: /\bhf_[A-Za-z0-9]{30,}\b/ },
  { kind: "SendGrid API key", pattern: /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}/ },
  {
    kind: "JSON Web Token",
    pattern: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/,
  },
  { kind: "private key", pattern: /-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----/ },
];

// ${VAR}, ${env:VAR}, ${input:id}, $VAR, %VAR% (Windows) and VS Code ${config:...}.
const PLACEHOLDER =
  /\$\{[A-Za-z_][\w.:-]*\}|\$[A-Za-z_]\w*|%[A-Za-z_]\w*%|\{\{[^}]+\}\}/g;

// Names that suggest the value is a credential.
const SECRET_NAME =
  /(?:^|[_\-.])(?:api[_-]?key|apikey|key|token|secret|passw(?:or)?d|passwd|pwd|auth|authorization|credential|credentials|private[_-]?key|access[_-]?key|client[_-]?secret)(?:$|[_\-.])/i;

// Names that end in KEY/TOKEN but hold something harmless.
const HARMLESS_NAME = /(?:^|[_\-.])(?:public|publishable|key[_-]?id|keyboard|monkey)(?:$|[_\-.])/i;

const SECRET_FLAGS =
  /^--?(?:api[_-]?key|apikey|token|access[_-]?token|auth[_-]?token|secret|password|passwd|auth|key)$/i;

function isPlaceholderOnly(value: string): boolean {
  const stripped = value
    .replace(/^(?:Bearer|Basic|Token)\s+/i, "")
    .replace(PLACEHOLDER, "")
    .trim();
  return stripped === "";
}

function looksLikePlaceholderWord(value: string): boolean {
  return /^(?:your[_-]?|<|\[|x{4,}|\*{3,}|changeme|change[_-]?me|example|placeholder|todo|replace)/i.test(
    value.trim(),
  );
}

function findKnownToken(value: string): TokenPattern | undefined {
  return TOKEN_PATTERNS.find((t) => t.pattern.test(value));
}

/** Masks a value so a report never repeats the secret in full. */
export function maskSecret(value: string): string {
  const v = value.trim();
  if (v.length <= 8) return "*".repeat(v.length);
  return `${v.slice(0, 4)}${"*".repeat(Math.min(v.length - 4, 12))}`;
}

function entropy(value: string): number {
  const counts = new Map<string, number>();
  for (const ch of value) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let h = 0;
  for (const n of counts.values()) {
    const p = n / value.length;
    h -= p * Math.log2(p);
  }
  return h;
}

/** A long mixed string with no spaces, like a generated key. */
function looksRandom(value: string): boolean {
  const v = value.trim();
  if (v.length < 20 || /\s/.test(v)) return false;
  if (/^[./~]|^[A-Za-z]:\\|^https?:\/\//.test(v)) return false; // paths and URLs
  const classes = [/[a-z]/, /[A-Z]/, /\d/].filter((r) => r.test(v)).length;
  return classes >= 2 && entropy(v) >= 3.5;
}

interface Candidate {
  location: string;
  /** Name of the env var, header or flag the value belongs to, if known. */
  name?: string;
  value: string;
  /** For headers: the Authorization scheme, kept out of the check. */
  scheme?: string;
}

function splitScheme(value: string): { scheme?: string; rest: string } {
  const m = /^(Bearer|Basic|Token)\s+(.+)$/i.exec(value.trim());
  return m ? { scheme: m[1], rest: m[2] } : { rest: value };
}

function check(server: string, c: Candidate): Finding | undefined {
  const { rest } = splitScheme(c.value);
  const value = rest.trim();
  if (value === "" || isPlaceholderOnly(c.value)) return undefined;

  const known = findKnownToken(value);
  const secretName =
    c.name !== undefined && SECRET_NAME.test(c.name) && !HARMLESS_NAME.test(c.name);

  let reason: string | undefined;
  let severity: Severity = "high";
  if (known) {
    reason = `looks like a ${known.kind}`;
  } else if (secretName && !looksLikePlaceholderWord(value)) {
    if (looksRandom(value)) {
      reason = `"${c.name}" holds what looks like a real credential`;
    } else if (value.length >= 8) {
      reason = `"${c.name}" holds a fixed value`;
      severity = "medium";
    }
  } else if (c.scheme && looksRandom(value)) {
    reason = "is a fixed authorization credential";
  }
  if (!reason) return undefined;

  return {
    rule: "hardcoded-secret",
    severity,
    server,
    location: c.location,
    message: `The value in ${c.location} ${reason}. Move it to an environment variable and use a \${ENV_VAR} placeholder.`,
    evidence: maskSecret(value),
  };
}

function collectCandidates(server: NormalizedServer): Candidate[] {
  const out: Candidate[] = [];
  for (const [name, value] of Object.entries(server.env)) {
    out.push({ location: `env.${name}`, name, value });
  }
  for (const [name, value] of Object.entries(server.headers)) {
    out.push({ location: `headers.${name}`, name, value });
  }

  const args = server.args;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    const location = `args[${i}]`;

    // --api-key=VALUE or API_KEY=VALUE
    const eq = /^(--?[\w-]+|[A-Z][A-Z0-9_]+)=(.*)$/.exec(arg);
    if (eq) {
      out.push({ location, name: eq[1].replace(/^--?/, ""), value: eq[2] });
      continue;
    }
    // --api-key VALUE
    if (SECRET_FLAGS.test(arg) && i + 1 < args.length) {
      out.push({ location: `args[${i + 1}]`, name: arg.replace(/^--?/, ""), value: args[i + 1] });
      i++;
      continue;
    }
    // A bare token anywhere in the arguments, or one inside a URL.
    out.push({ location, value: arg });
    const urlCreds = /^[a-z][a-z0-9+.-]*:\/\/([^:/@\s]+):([^@\s]+)@/i.exec(arg);
    if (urlCreds) {
      out.push({ location, name: "password", value: urlCreds[2] });
    }
  }

  if (server.url) {
    const urlCreds = /^[a-z][a-z0-9+.-]*:\/\/([^:/@\s]+):([^@\s]+)@/i.exec(server.url);
    if (urlCreds) out.push({ location: "url", name: "password", value: urlCreds[2] });
    out.push({ location: "url", value: server.url });
  }
  return out;
}

/**
 * Finds API keys, tokens and passwords written directly into a server's env,
 * headers, arguments or URL. Values that are only a placeholder such as
 * ${API_KEY}, ${env:API_KEY} or ${input:api-key} are treated as safe.
 */
export function detectHardcodedSecrets(server: NormalizedServer): Finding[] {
  const findings: Finding[] = [];
  const seen = new Set<string>();
  for (const candidate of collectCandidates(server)) {
    const finding = check(server.name, candidate);
    if (!finding) continue;
    const key = `${finding.location}|${finding.evidence}`;
    if (seen.has(key)) continue;
    seen.add(key);
    findings.push(finding);
  }
  return findings;
}
