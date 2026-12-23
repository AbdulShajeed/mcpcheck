import type { NormalizedServer } from "@/lib/config/parse";
import {
  describeSecret,
  maskSecret,
  SECRET_FLAGS,
  type SecretCandidate,
} from "./secret-match";
import type { Finding } from "./types";

export {
  describeSecret,
  findKnownToken,
  maskSecret,
  isPlaceholderOnly,
  SECRET_FLAGS,
  splitScheme,
  type SecretCandidate,
} from "./secret-match";

type Candidate = SecretCandidate;

function check(server: string, c: Candidate): Finding | undefined {
  const verdict = describeSecret(c);
  if (!verdict) return undefined;

  return {
    rule: "hardcoded-secret",
    severity: verdict.severity,
    server,
    location: c.location,
    message: `The value in ${c.location} ${verdict.reason}. Move it to an environment variable and use a \${ENV_VAR} placeholder.`,
    evidence: maskSecret(verdict.value),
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
