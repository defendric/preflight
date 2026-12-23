import type { Check, Finding } from "../types.js";
import { codeFiles, matches, snippetAt } from "./helpers.js";

/** DS-CORS: permissive CORS, especially wildcard origin together with credentials. */
export const corsCheck: Check = {
  id: "DS-CORS",
  title: "Permissive CORS configuration",
  run(ctx): Finding[] {
    const findings: Finding[] = [];

    for (const f of codeFiles(ctx)) {
      // cors({ origin: "*", credentials: true }) and variants
      for (const { m, line } of matches(ctx, f, /cors\s*\(\s*\{[\s\S]{0,160}?\}\s*\)/)) {
        const block = m[0];
        const wildcard = /origin\s*:\s*["'`]\*["'`]|origin\s*:\s*true/.test(block);
        const creds = /credentials\s*:\s*true/.test(block);
        if (wildcard && creds) {
          findings.push(mk("DS-CORS-001", "Wildcard CORS origin with credentials", "high", f.rel, line, snippetAt(f, m.index, 160),
            "Allowing any origin (`*`/`true`) together with credentials lets any website make authenticated requests to your API as the logged-in user. Browsers normally forbid this combination for a reason.",
            "Pin `origin` to an explicit allow-list of your own domains. Never combine a wildcard origin with `credentials: true`."));
        } else if (wildcard) {
          findings.push(mk("DS-CORS-002", "Wildcard CORS origin", "low", f.rel, line, snippetAt(f, m.index, 160),
            "Any website can call this API. That is fine for a truly public, unauthenticated API, but risky if responses are user-specific.",
            "Restrict `origin` to the domains that actually need access."));
        }
      }

      // Raw header: Access-Control-Allow-Origin: *
      for (const { m, line } of matches(ctx, f, /Access-Control-Allow-Origin["'`\s:,]+\*/)) {
        findings.push(mk("DS-CORS-003", "`Access-Control-Allow-Origin: *` set manually", "low", f.rel, line, snippetAt(f, m.index),
          "A wildcard Access-Control-Allow-Origin header exposes this endpoint to every website.",
          "Echo back only trusted origins from an allow-list."));
      }
    }

    return findings;
  },
};

function mk(
  ruleId: string, title: string, severity: Finding["severity"],
  file: string, line: number, snippet: string, description: string, remediation: string,
): Finding {
  return { ruleId, title, severity, confidence: "medium", owasp: "A05:2021", cwe: "CWE-942", file, line, snippet, description, remediation };
}
