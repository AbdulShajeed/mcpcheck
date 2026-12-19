import type { NormalizedServer } from "@/lib/config/parse";
import type { Finding, Severity } from "./types";

interface UrlSpot {
  location: string;
  value: string;
}

const URL_LIKE = /^([a-z][a-z0-9+.-]*):\/\/(.*)$/i;

// Schemes that are fine for a remote MCP server when used with TLS, or locally.
const WEB_SCHEMES = new Set(["http", "https", "ws", "wss"]);

function isPlaceholder(value: string): boolean {
  return /^\$\{[^}]+\}$|^\$[A-Za-z_]\w*$|^\{\{[^}]+\}\}$/.test(value.trim());
}

/** True for localhost, loopback, and the "all interfaces" address on this machine. */
export function isLocalHost(hostname: string): boolean {
  const h = hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
  if (h === "localhost" || h.endsWith(".localhost")) return true;
  if (h === "::1" || h === "0:0:0:0:0:0:0:1") return true;
  if (h === "0.0.0.0") return true;
  return /^127(?:\.\d{1,3}){3}$/.test(h);
}

function parseIpv4(hostname: string): number[] | null {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(hostname);
  if (!m) return null;
  const parts = m.slice(1).map(Number);
  return parts.every((n) => n <= 255) ? parts : null;
}

/** True for an IP address literal that is not local, private or link-local. */
export function isPublicIp(hostname: string): boolean {
  const h = hostname.replace(/^\[|\]$/g, "");
  const v4 = parseIpv4(h);
  if (v4) {
    const [a, b] = v4;
    if (a === 10 || a === 127 || a === 0) return false;
    if (a === 192 && b === 168) return false;
    if (a === 172 && b >= 16 && b <= 31) return false;
    if (a === 169 && b === 254) return false;
    if (a === 100 && b >= 64 && b <= 127) return false; // carrier-grade NAT
    return true;
  }
  if (h.includes(":")) {
    const lower = h.toLowerCase();
    if (isLocalHost(lower)) return false;
    if (/^f[cd]/.test(lower) || /^fe[89ab]/.test(lower)) return false; // unique local, link local
    return /^[0-9a-f:.]+$/.test(lower);
  }
  return false;
}

function maskUrl(value: string): string {
  return value.replace(/^([a-z][a-z0-9+.-]*:\/\/)([^:/@\s]+):([^@\s]+)@/i, (_m, scheme: string, user: string) =>
    `${scheme}${user}:****@`,
  );
}

function finding(
  server: string,
  severity: Severity,
  location: string,
  message: string,
  evidence: string,
): Finding {
  return { rule: "insecure-remote-url", severity, server, location, message, evidence: maskUrl(evidence) };
}

function collectSpots(server: NormalizedServer): UrlSpot[] {
  const spots: UrlSpot[] = [];
  if (server.url) spots.push({ location: "url", value: server.url });
  // Some configs put the endpoint in args, for example mcp-remote https://...
  server.args.forEach((arg, i) => {
    const eq = /^(--?[\w-]+)=(.+)$/.exec(arg);
    const value = eq ? eq[2] : arg;
    if (URL_LIKE.test(value.trim()) || /^\/\//.test(value.trim())) {
      spots.push({ location: `args[${i}]`, value: value.trim() });
    }
  });
  return spots;
}

function checkUrl(server: NormalizedServer, spot: UrlSpot): Finding[] {
  const findings: Finding[] = [];
  const raw = spot.value;
  if (isPlaceholder(raw)) return findings;
  const where = spot.location === "url" ? "The server URL" : spot.location;

  if (raw.startsWith("//")) {
    findings.push(
      finding(
        server.name,
        "low",
        spot.location,
        `${where} is a URL without a scheme (${raw}). Write the full https:// address so the connection cannot fall back to plain HTTP.`,
        raw,
      ),
    );
    return findings;
  }

  const m = URL_LIKE.exec(raw);
  if (!m) return findings;
  const scheme = m[1].toLowerCase();

  if (!WEB_SCHEMES.has(scheme)) {
    const danger = ["file", "javascript", "data", "vbscript"].includes(scheme);
    findings.push(
      finding(
        server.name,
        danger ? "high" : "medium",
        spot.location,
        `${where} uses the "${scheme}:" scheme, which is not a normal MCP transport (https, http, ws or wss). Check where this address points.`,
        raw,
      ),
    );
    return findings;
  }

  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    findings.push(
      finding(server.name, "low", spot.location, `${where} is not a valid URL.`, raw),
    );
    return findings;
  }

  const local = isLocalHost(url.hostname);

  if (url.username !== "" || url.password !== "") {
    findings.push(
      finding(
        server.name,
        "high",
        spot.location,
        `${where} has a username or password written into it. Move the credential to a header that uses a \${ENV_VAR} placeholder.`,
        raw,
      ),
    );
  }

  if ((scheme === "http" || scheme === "ws") && !local) {
    findings.push(
      finding(
        server.name,
        "medium",
        spot.location,
        `${where} uses plain ${scheme}://, so traffic and any auth headers travel unencrypted. Use ${scheme === "http" ? "https" : "wss"}:// instead.`,
        raw,
      ),
    );
  }

  if (isPublicIp(url.hostname)) {
    findings.push(
      finding(
        server.name,
        scheme === "http" || scheme === "ws" ? "medium" : "low",
        spot.location,
        `${where} points at the raw IP address ${url.hostname} instead of a host name, so its TLS certificate cannot be checked against a name and the address is hard to recognise. Use the service's host name.`,
        raw,
      ),
    );
  }
  return findings;
}

/**
 * Flags remote MCP endpoints that use plain http:// or ws:// outside the local
 * machine, carry a username or password in the URL, point at a raw public IP
 * address, or use a scheme other than https, http, ws or wss.
 */
export function detectInsecureRemoteUrls(server: NormalizedServer): Finding[] {
  return collectSpots(server).flatMap((spot) => checkUrl(server, spot));
}
