import type { Check, Finding } from "../types.js";
import { codeFiles, matches, snippetAt } from "./helpers.js";

/** DS-CREDS: hardcoded default / weak credentials and disabled auth. */
export const defaultCredsCheck: Check = {
  id: "DS-CREDS",
  title: "Default / weak hardcoded credentials",
  run(ctx): Finding[] {
    const findings: Finding[] = [];
    const weak = /(password|passwd|pwd|pass)\s*[:=]\s*["'`](admin|administrator|password|passw0rd|123456|12345678|root|toor|changeme|letmein|secret|qwerty|test|guest|default|admin123|password1)["'`]/i;

    for (const f of codeFiles(ctx)) {
      for (const { m, line } of matches(ctx, f, weak)) {
        findings.push({
          ruleId: "DS-CREDS-001",
          title: "Weak/default password hardcoded",
          severity: "high",
          confidence: "medium",
          owasp: "A07:2021",
          cwe: "CWE-798",
          file: f.rel,
          line,
          snippet: snippetAt(f, m.index).replace(/["'`][^"'`]+["'`]\s*$/, '"****"'),
          description: `A well-known weak password is hardcoded in \`${f.rel}\`. Default credentials are the first thing attackers try.`,
          remediation: "Remove the hardcoded credential, require a strong password set via environment/secret, and force a change on first use.",
        });
      }

      // Admin/auth check short-circuited: a role/guard flag hardcoded to true.
      for (const { m, line } of matches(ctx, f, /(?:isAdmin|requireAuth|checkAuth|isAuthorized|hasAccess|bypassAuth|skipAuth)\s*=\s*true\b/i)) {
        // Skip obvious React state (`const [x, setX] = useState(true)`) and
        // destructuring — those are benign UI state, not an auth override.
        const lineText = snippetAt(f, m.index);
        if (/useState|const\s*\[|let\s*\[|=>\s*true/.test(lineText)) continue;
        findings.push({
          ruleId: "DS-CREDS-002",
          title: "Authorization flag hardcoded to `true`",
          severity: "high",
          confidence: "low",
          owasp: "A01:2021",
          cwe: "CWE-285",
          file: f.rel,
          line,
          snippet: snippetAt(f, m.index),
          description: "An auth/authorization flag is hardcoded to `true`, which may be leftover debug code that grants everyone access.",
          remediation: "Compute the flag from the real session/role check; remove any debug override before shipping.",
        });
      }
    }

    return findings;
  },
};
