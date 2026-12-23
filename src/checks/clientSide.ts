import type { Check, Finding } from "../types.js";
import { codeFiles, matches, snippetAt } from "./helpers.js";

/** DS-CLIENT: browser-side mistakes (token storage, postMessage, tabnabbing, mixed content). */
export const clientSideCheck: Check = {
  id: "DS-CLIENT",
  title: "Client-side / browser security mistakes",
  run(ctx): Finding[] {
    const findings: Finding[] = [];
    const web = codeFiles(ctx).filter((f) => ["js", "jsx", "ts", "tsx", "vue", "svelte"].includes(f.ext));

    for (const f of web) {
      // Tokens in localStorage / sessionStorage.
      for (const { m, line } of matches(ctx, f, /(?:localStorage|sessionStorage)\.setItem\s*\(\s*["'`][^"'`]*(token|jwt|secret|password|auth|api[_-]?key)/i)) {
        findings.push(mk("DS-CLIENT-001", "Auth token stored in localStorage", "medium", "A05:2021", "CWE-922", f.rel, line, snippetAt(f, m.index),
          "Tokens in localStorage/sessionStorage are readable by any JavaScript on the page, so a single XSS steals the user's session.",
          "Store session tokens in HttpOnly, Secure, SameSite cookies instead of web storage."));
      }
      // postMessage without origin check / wildcard target.
      for (const { m, line } of matches(ctx, f, /\.postMessage\s*\([^,]+,\s*["'`]\*["'`]\s*\)/)) {
        findings.push(mk("DS-CLIENT-002", "`postMessage` to wildcard origin `*`", "medium", "A05:2021", "CWE-346", f.rel, line, snippetAt(f, m.index),
          "Sending postMessage with target `*` delivers the data to any origin that happens to receive it.",
          "Specify the exact target origin, and on the receiver verify `event.origin`."));
      }
      for (const { m, line } of matches(ctx, f, /addEventListener\s*\(\s*["'`]message["'`]/)) {
        const near = f.text.slice(m.index, m.index + 300);
        if (!/\.origin\b/.test(near)) {
          findings.push(mk("DS-CLIENT-003", "`message` listener without an origin check", "medium", "A05:2021", "CWE-346", f.rel, line, snippetAt(f, m.index),
            "A `message` event handler that doesn't check `event.origin` will act on messages from any site embedded with your page.",
            "Verify `event.origin` against an allow-list before trusting the message."));
        }
      }
      // target="_blank" without rel=noopener.
      for (const { m, line } of matches(ctx, f, /target\s*=\s*["'`]_blank["'`]/)) {
        const near = f.text.slice(Math.max(0, m.index - 120), m.index + 120);
        if (!/rel\s*=\s*["'`][^"'`]*noopener/.test(near)) {
          findings.push(mk("DS-CLIENT-004", "`target=\"_blank\"` without `rel=\"noopener\"`", "low", "A05:2021", "CWE-1022", f.rel, line, snippetAt(f, m.index),
            "A `_blank` link without `noopener` lets the opened page control your tab via `window.opener` (reverse tabnabbing).",
            "Add `rel=\"noopener noreferrer\"` to external `_blank` links."));
        }
      }
      // Hardcoded http:// API/base URL.
      for (const { m, line } of matches(ctx, f, /(?:baseURL|apiUrl|API_URL|endpoint|fetch)\s*[:=(]\s*["'`]http:\/\/(?!localhost|127\.0\.0\.1|0\.0\.0\.0)/)) {
        findings.push(mk("DS-CLIENT-005", "Plain `http://` endpoint (no TLS)", "low", "A02:2021", "CWE-319", f.rel, line, snippetAt(f, m.index),
          "An API call over plain HTTP can be read and modified in transit.",
          "Use `https://` for all remote endpoints."));
      }
    }

    return findings;
  },
};

function mk(
  ruleId: string, title: string, severity: Finding["severity"], owasp: string, cwe: string,
  file: string, line: number, snippet: string, description: string, remediation: string,
): Finding {
  return { ruleId, title, severity, confidence: "medium", owasp, cwe, file, line, snippet, description, remediation };
}
