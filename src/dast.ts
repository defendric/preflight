import type { Finding } from "./types.js";

/**
 * Passive / safe-active checks against a RUNNING app.
 *
 * Safety: by default this only runs against localhost, *.localhost and
 * private-range IPv4 literals (the app you own and are about to launch),
 * and only when the host is an exact IP literal — never a DNS name that
 * merely starts with a private prefix. It sends a small number
 * of benign GET requests — no exploits, no auth bypass, no fuzzing. This is
 * a launch sanity check, not a penetration test.
 */

const PRIVATE_V4 = /^(10\.|127\.|0\.0\.0\.0$|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[0-1]\d|12[0-7])\.)/;

export function isLocalTarget(hostname: string): boolean {
  const h = hostname.replace(/^\[|\]$/g, "").toLowerCase();
  if (h === "localhost" || h === "::1" || h === "0:0:0:0:0:0:0:1") return true;
  // RFC 6761: *.localhost is reserved and resolves to loopback.
  if (h.endsWith(".localhost")) return true;
  // Private/loopback IPv4 — ONLY when the host is an exact dotted-quad literal,
  // so a name like "127.0.0.1.evil.com" (which merely starts with a private
  // prefix) can never ride through. This is the tool's core safety guarantee.
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(h) && PRIVATE_V4.test(h)) return true;
  return false;
}

interface Probe {
  status: number;
  headers: Headers;
  body: string;
  url: string;
}

async function get(url: string, headers: Record<string, string> = {}): Promise<Probe | null> {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 8000);
  try {
    const res = await fetch(url, {
      method: "GET",
      redirect: "manual",
      signal: ctrl.signal,
      headers: { "user-agent": "defendric-preflight/0.1 (+https://defendric.com)", ...headers },
    });
    let body = "";
    try {
      const buf = await res.arrayBuffer();
      body = Buffer.from(buf.slice(0, 64 * 1024)).toString("utf8");
    } catch { /* ignore body read errors */ }
    return { status: res.status, headers: res.headers, body, url };
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

export async function scanUrl(
  rawUrl: string,
  opts: { allowRemote?: boolean } = {},
): Promise<{ findings: Finding[]; reached: boolean; target: string }> {
  let url: URL;
  try {
    url = new URL(rawUrl.includes("://") ? rawUrl : `http://${rawUrl}`);
  } catch {
    throw new Error(`Invalid URL: ${rawUrl}`);
  }

  if (!isLocalTarget(url.hostname) && !opts.allowRemote) {
    throw new Error(
      `Refusing to scan a non-local target (${url.hostname}). The live scanner only runs against localhost / private addresses — the app you own. ` +
      `If you own this host and have permission to test it, re-run with --allow-remote-target.`,
    );
  }

  const findings: Finding[] = [];
  const root = await get(url.toString());
  if (!root) {
    return { findings, reached: false, target: url.toString() };
  }

  const h = root.headers;
  const isHttps = url.protocol === "https:";

  // ---- Security headers ----
  const headerChecks: Array<{ name: string; present: boolean; sev: Finding["severity"]; desc: string; fix: string; onlyHttps?: boolean }> = [
    { name: "Content-Security-Policy", present: !!h.get("content-security-policy"), sev: "medium",
      desc: "No Content-Security-Policy. CSP is the strongest defence against cross-site scripting and data injection.",
      fix: "Add a Content-Security-Policy header; start with `default-src 'self'` and loosen only as needed." },
    { name: "X-Content-Type-Options", present: (h.get("x-content-type-options") || "").toLowerCase().includes("nosniff"), sev: "low",
      desc: "Missing `X-Content-Type-Options: nosniff`, so browsers may MIME-sniff responses into executable types.",
      fix: "Send `X-Content-Type-Options: nosniff`." },
    { name: "X-Frame-Options / frame-ancestors", present: !!h.get("x-frame-options") || /frame-ancestors/i.test(h.get("content-security-policy") || ""), sev: "medium",
      desc: "No clickjacking protection (neither X-Frame-Options nor CSP frame-ancestors). Your pages can be framed by a malicious site to trick users into clicks.",
      fix: "Send `X-Frame-Options: DENY` or set `frame-ancestors 'none'` in your CSP." },
    { name: "Strict-Transport-Security", present: !!h.get("strict-transport-security"), sev: "low", onlyHttps: true,
      desc: "No HSTS header. Browsers won't enforce HTTPS, leaving users open to a downgrade on the first request.",
      fix: "Send `Strict-Transport-Security: max-age=63072000; includeSubDomains`." },
    { name: "Referrer-Policy", present: !!h.get("referrer-policy"), sev: "low",
      desc: "No Referrer-Policy, so full URLs (which may contain tokens/ids) can leak to third-party sites.",
      fix: "Send `Referrer-Policy: strict-origin-when-cross-origin` or stricter." },
  ];
  for (const c of headerChecks) {
    if (c.onlyHttps && !isHttps) continue;
    if (!c.present) {
      findings.push({
        ruleId: `DS-LIVE-HDR-${c.name.replace(/[^A-Za-z]/g, "").slice(0, 8).toUpperCase()}`,
        title: `Missing header: ${c.name}`,
        severity: c.sev,
        confidence: "high",
        owasp: "A05:2021",
        cwe: "CWE-693",
        file: url.toString(),
        description: c.desc,
        remediation: c.fix,
      });
    }
  }

  // ---- Version disclosure ----
  for (const hdr of ["server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"]) {
    const v = h.get(hdr);
    if (v && /\d/.test(v)) {
      findings.push({
        ruleId: "DS-LIVE-VER",
        title: `Server version disclosed in \`${hdr}\``,
        severity: "low",
        confidence: "high",
        owasp: "A05:2021",
        cwe: "CWE-200",
        file: url.toString(),
        snippet: `${hdr}: ${v}`,
        description: `The \`${hdr}\` header advertises \`${v}\`. Version banners help attackers match known exploits to your stack.`,
        remediation: "Remove or generalise the header (e.g. Express: `app.disable('x-powered-by')`).",
      });
    }
  }

  // ---- Cookie flags ----
  const setCookies = typeof (h as unknown as { getSetCookie?: () => string[] }).getSetCookie === "function"
    ? (h as unknown as { getSetCookie: () => string[] }).getSetCookie()
    : (h.get("set-cookie") ? [h.get("set-cookie") as string] : []);
  for (const cookie of setCookies) {
    const name = cookie.split("=")[0];
    const flags: string[] = [];
    if (!/;\s*HttpOnly/i.test(cookie)) flags.push("HttpOnly");
    if (isHttps && !/;\s*Secure/i.test(cookie)) flags.push("Secure");
    if (!/;\s*SameSite/i.test(cookie)) flags.push("SameSite");
    if (flags.length) {
      findings.push({
        ruleId: "DS-LIVE-COOKIE",
        title: `Cookie \`${name}\` missing ${flags.join(", ")}`,
        severity: /sess|auth|token|jwt|sid/i.test(name) ? "medium" : "low",
        confidence: "high",
        owasp: "A05:2021",
        cwe: "CWE-614",
        file: url.toString(),
        description: `The cookie \`${name}\` is set without ${flags.join(", ")}. Missing HttpOnly allows theft via XSS; missing Secure sends it over HTTP; missing SameSite exposes it to CSRF.`,
        remediation: "Set HttpOnly, Secure (in production) and SameSite=Lax/Strict on session and auth cookies.",
      });
    }
  }

  // ---- CORS reflection ----
  const corsProbe = await get(url.toString(), { origin: "https://defendric-cors-probe.example" });
  if (corsProbe) {
    const acao = corsProbe.headers.get("access-control-allow-origin");
    const acac = (corsProbe.headers.get("access-control-allow-credentials") || "").toLowerCase() === "true";
    if (acao === "https://defendric-cors-probe.example" && acac) {
      findings.push({
        ruleId: "DS-LIVE-CORS",
        title: "CORS reflects any origin with credentials",
        severity: "high",
        confidence: "high",
        owasp: "A05:2021",
        cwe: "CWE-942",
        file: url.toString(),
        description: "The server echoed an arbitrary Origin back in Access-Control-Allow-Origin and allows credentials. Any website can make authenticated requests to this API as the logged-in user.",
        remediation: "Reflect only origins from an explicit allow-list, and never combine credentials with a reflected/wildcard origin.",
      });
    } else if (acao === "*") {
      findings.push({
        ruleId: "DS-LIVE-CORS2",
        title: "CORS allows any origin (`*`)",
        severity: "low",
        confidence: "high",
        owasp: "A05:2021",
        cwe: "CWE-942",
        file: url.toString(),
        description: "Access-Control-Allow-Origin is `*`. Fine for a truly public API, risky if responses are user-specific.",
        remediation: "Restrict the allowed origins to your own domains if responses contain user data.",
      });
    }
  }

  // ---- Exposed sensitive files ----
  const sensitive: Array<{ path: string; looksLike: RegExp; name: string; sev: Finding["severity"] }> = [
    { path: "/.env", looksLike: /^[A-Z0-9_]+\s*=/m, name: ".env file", sev: "critical" },
    { path: "/.git/config", looksLike: /\[core\]|\[remote/, name: ".git/config", sev: "high" },
    { path: "/.git/HEAD", looksLike: /ref:\s*refs\//, name: ".git directory", sev: "high" },
    { path: "/config.json", looksLike: /[{]/, name: "config.json", sev: "low" },
    { path: "/.aws/credentials", looksLike: /aws_access_key_id/i, name: "AWS credentials", sev: "critical" },
    { path: "/server-status", looksLike: /Apache Server Status/i, name: "Apache server-status", sev: "medium" },
    { path: "/.DS_Store", looksLike: /Bud1|\x00\x00\x00\x01Bud1/, name: ".DS_Store", sev: "low" },
  ];
  const base = `${url.protocol}//${url.host}`;
  for (const s of sensitive) {
    const probe = await get(base + s.path);
    if (probe && probe.status === 200 && s.looksLike.test(probe.body)) {
      findings.push({
        ruleId: "DS-LIVE-EXPOSED",
        title: `Exposed ${s.name} at ${s.path}`,
        severity: s.sev,
        confidence: "high",
        owasp: "A05:2021",
        cwe: "CWE-538",
        file: base + s.path,
        description: `\`${s.path}\` is publicly reachable and returns ${s.name} content. This should never be served to the internet.`,
        remediation: `Block ${s.path} at the web server / CDN and remove the file from the deploy artifact.`,
      });
    }
  }

  // ---- Directory listing ----
  if (/<title>Index of|Directory listing for|\[To Parent Directory\]/i.test(root.body)) {
    findings.push({
      ruleId: "DS-LIVE-DIRLIST",
      title: "Directory listing enabled",
      severity: "medium",
      confidence: "high",
      owasp: "A05:2021",
      cwe: "CWE-548",
      file: url.toString(),
      description: "The server returns an auto-generated directory listing, exposing file names an attacker can browse.",
      remediation: "Disable directory listing (e.g. Nginx `autoindex off`, Apache `Options -Indexes`).",
    });
  }

  // ---- Error / stack-trace disclosure ----
  const errProbe = await get(base + "/preflight-nonexistent-" + Date.now());
  if (errProbe && /at\s+\/.+:\d+:\d+|Traceback \(most recent call last\)|Exception in|stack trace|\.java:\d+\)|node_modules\/.+:\d+/i.test(errProbe.body)) {
    findings.push({
      ruleId: "DS-LIVE-STACK",
      title: "Stack trace / internal error disclosed",
      severity: "medium",
      confidence: "medium",
      owasp: "A05:2021",
      cwe: "CWE-209",
      file: base + "/<404>",
      description: "An error response leaks an internal stack trace or file paths, revealing your framework, structure and sometimes secrets.",
      remediation: "Return generic error pages in production; log details server-side only (e.g. disable debug mode).",
    });
  }

  return { findings, reached: true, target: url.toString() };
}
