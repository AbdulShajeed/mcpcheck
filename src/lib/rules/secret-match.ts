/**
 * Shared secret-matching helpers used by the hardcoded-secret rule and by the
 * hardened config generator, so both agree on what counts as a secret.
 */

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
export const PLACEHOLDER =
  /\$\{[A-Za-z_][\w.:-]*\}|\$[A-Za-z_]\w*|%[A-Za-z_]\w*%|\{\{[^}]+\}\}/g;

// Names that suggest the value is a credential.
export const SECRET_NAME =
  /(?:^|[_\-.])(?:api[_-]?key|apikey|key|token|secret|passw(?:or)?d|passwd|pwd|auth|authorization|credential|credentials|private[_-]?key|access[_-]?key|client[_-]?secret)(?:$|[_\-.])/i;

// Names that end in KEY/TOKEN but hold something harmless.
export const HARMLESS_NAME =
  /(?:^|[_\-.])(?:public|publishable|key[_-]?id|keyboard|monkey|donkey|hotkey|primary[_-]?key|foreign[_-]?key|sort[_-]?key|partition[_-]?key|cache[_-]?key|key[_-]?(?:file|path)|token[_-]?(?:count|limit|length|expiry|ttl)|auth[_-]?(?:type|method|mode))(?:$|[_\-.])/i;

export const SECRET_FLAGS =
  /^--?(?:api[_-]?key|apikey|token|access[_-]?token|auth[_-]?token|secret|password|passwd|auth|key)$/i;

export function isPlaceholderOnly(value: string): boolean {
  const stripped = value
    .replace(/^(?:Bearer|Basic|Token)\s+/i, "")
    .replace(PLACEHOLDER, "")
    .trim();
  return stripped === "";
}

export function looksLikePlaceholderWord(value: string): boolean {
  return /^(?:your[_-]?|<|\[|x{4,}|\*{3,}|changeme|change[_-]?me|example|placeholder|todo|replace)/i.test(
    value.trim(),
  );
}

export function findKnownToken(value: string): TokenPattern | undefined {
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
export function looksRandom(value: string): boolean {
  const v = value.trim();
  if (v.length < 20 || /\s/.test(v)) return false;
  if (/^[./~]|^[A-Za-z]:\\|^https?:\/\//.test(v)) return false; // paths and URLs
  const classes = [/[a-z]/, /[A-Z]/, /\d/].filter((r) => r.test(v)).length;
  return classes >= 2 && entropy(v) >= 3.5;
}

/** Splits "Bearer xyz" into its scheme and the credential that follows. */
export function splitScheme(value: string): { scheme?: string; rest: string } {
  const m = /^(Bearer|Basic|Token)\s+(.+)$/i.exec(value.trim());
  return m ? { scheme: m[1], rest: m[2] } : { rest: value };
}

/** One value that might hold a secret, and where it came from. */
export interface SecretCandidate {
  /** Where it was found, for example `env.API_KEY` or `args[2]`. */
  location: string;
  /** Name of the env var, header or flag the value belongs to, if known. */
  name?: string;
  value: string;
  /** For headers: the Authorization scheme, kept out of the check. */
  scheme?: string;
}

/**
 * Decides whether a candidate holds a hardcoded secret, the same way the
 * hardcoded-secret rule does. Returns why, or undefined when it looks safe.
 */
export function describeSecret(
  c: SecretCandidate,
): { reason: string; severity: "high" | "medium"; value: string } | undefined {
  const { rest } = splitScheme(c.value);
  const value = rest.trim();
  if (value === "" || isPlaceholderOnly(c.value)) return undefined;

  const known = findKnownToken(value);
  const secretName =
    c.name !== undefined && SECRET_NAME.test(c.name) && !HARMLESS_NAME.test(c.name);

  if (known) {
    return { reason: `looks like a ${known.kind}`, severity: "high", value };
  }
  if (secretName && !looksLikePlaceholderWord(value)) {
    if (looksRandom(value)) {
      return {
        reason: `"${c.name}" holds what looks like a real credential`,
        severity: "high",
        value,
      };
    }
    if (value.length >= 8) {
      return { reason: `"${c.name}" holds a fixed value`, severity: "medium", value };
    }
  } else if (c.scheme && looksRandom(value)) {
    return { reason: "is a fixed authorization credential", severity: "high", value };
  }
  return undefined;
}
