import type { Check, Finding } from "../types.js";
import { codeFiles, matches, snippetAt } from "./helpers.js";

/** DS-COOKIE: insecure cookie / session configuration. */
export const cookiesCheck: Check = {
  id: "DS-COOKIE",
  title: "Insecure cookie & session configuration",
  run(ctx): Finding[] {
    const findings: Finding[] = [];

    for (const f of codeFiles(ctx)) {
      // httpOnly: false on a cookie
      for (const { m, line } of matches(ctx, f, /httpOnly\s*:\s*false/i)) {
        findings.push(mk("DS-COOKIE-001", "Cookie set with `httpOnly: false`", "medium", f.rel, line, snippetAt(f, m.index),
          "Without HttpOnly, JavaScript (including injected XSS) can read the cookie — so a session/auth cookie can be stolen.",
          "Set `httpOnly: true` on session and auth cookies."));
      }
      // secure: false
      for (const { m, line } of matches(ctx, f, /secure\s*:\s*false/i)) {
        const near = f.text.slice(Math.max(0, m.index - 60), m.index + 10);
        if (/cookie|session|sameSite|httpOnly/i.test(near)) {
          findings.push(mk("DS-COOKIE-002", "Cookie set with `secure: false`", "low", f.rel, line, snippetAt(f, m.index),
            "A cookie without the Secure flag is sent over plain HTTP and can be intercepted.",
            "Set `secure: true` in production so cookies are only sent over HTTPS."));
        }
      }
      // sameSite none without secure
      for (const { m, line } of matches(ctx, f, /sameSite\s*:\s*["']?none["']?/i)) {
        findings.push(mk("DS-COOKIE-003", "`SameSite=None` cookie", "low", f.rel, line, snippetAt(f, m.index),
          "SameSite=None sends the cookie on cross-site requests (CSRF exposure) and must be paired with Secure.",
          "Use `SameSite=Lax` or `Strict` unless you truly need cross-site cookies; if you do, also set Secure."));
      }
      // Hardcoded session secret
      for (const { m, line } of matches(ctx, f, /(session|cookie)\s*\(\s*\{[\s\S]{0,120}?secret\s*:\s*["'`][^"'`]{3,}["'`]/i)) {
        findings.push(mk("DS-COOKIE-004", "Hardcoded session secret", "high", f.rel, line, snippetAt(f, m.index, 120),
          "A hardcoded session secret lets anyone who sees the source forge valid session cookies.",
          "Load the session secret from an environment variable and use a long random value."));
      }
    }

    return findings;
  },
};

function mk(
  ruleId: string, title: string, severity: Finding["severity"],
  file: string, line: number, snippet: string, description: string, remediation: string,
): Finding {
  return { ruleId, title, severity, confidence: "medium", owasp: "A05:2021", cwe: "CWE-614", file, line, snippet, description, remediation };
}
