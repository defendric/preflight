import type { Check, Finding } from "../types.js";
import { matches, snippetAt } from "./helpers.js";

/** DS-PY: Django / Flask / FastAPI production-hardening settings. */
export const pythonSettingsCheck: Check = {
  id: "DS-PY",
  title: "Python framework hardening (Django / Flask / FastAPI)",
  run(ctx): Finding[] {
    if (!ctx.stacks.has("python")) return [];
    const findings: Finding[] = [];

    for (const f of ctx.files) {
      if (f.ext !== "py") continue;

      // Django hardcoded SECRET_KEY
      for (const { m, line } of matches(ctx, f, /SECRET_KEY\s*=\s*["'][^"']{8,}["']/)) {
        if (/environ|getenv|config\(|os\.getenv/.test(f.text.slice(m.index, m.index + 80))) continue;
        findings.push(mk("DS-PY-001", "Django `SECRET_KEY` hardcoded", "high", "A02:2021", "CWE-798", f.rel, line, snippetAt(f, m.index).replace(/["'][^"']{8,}["']/, '"****"'),
          "A hardcoded Django SECRET_KEY lets anyone with the source forge sessions, signed cookies and password-reset tokens.",
          "Load SECRET_KEY from an environment variable and rotate it if it was committed."));
      }
      // Security cookie flags off
      for (const { m, line } of matches(ctx, f, /(SESSION_COOKIE_SECURE|CSRF_COOKIE_SECURE|SECURE_SSL_REDIRECT)\s*=\s*False/)) {
        findings.push(mk("DS-PY-002", `Django \`${m[1]} = False\``, "medium", "A05:2021", "CWE-614", f.rel, line, snippetAt(f, m.index),
          "This disables an HTTPS protection for cookies/redirects, so session and CSRF cookies can travel over plain HTTP.",
          "Set it to True in production settings."));
      }
      // Flask SECRET_KEY hardcoded
      for (const { m, line } of matches(ctx, f, /app\.(?:secret_key|config\[["']SECRET_KEY["']\])\s*=\s*["'][^"']{4,}["']/)) {
        findings.push(mk("DS-PY-003", "Flask `SECRET_KEY` hardcoded", "high", "A02:2021", "CWE-798", f.rel, line, snippetAt(f, m.index).replace(/["'][^"']{4,}["']/, '"****"'),
          "A hardcoded Flask secret key lets attackers forge session cookies.",
          "Load it from an environment variable."));
      }
      // FastAPI / Flask CORS allow all + credentials
      for (const { m, line } of matches(ctx, f, /allow_origins\s*=\s*\[\s*["']\*["']\s*\][\s\S]{0,80}?allow_credentials\s*=\s*True|allow_credentials\s*=\s*True[\s\S]{0,80}?allow_origins\s*=\s*\[\s*["']\*["']/)) {
        findings.push(mk("DS-PY-004", "FastAPI CORS: `*` origin with credentials", "high", "A05:2021", "CWE-942", f.rel, line, snippetAt(f, m.index, 160),
          "Allowing all origins together with credentials lets any website make authenticated requests as the logged-in user.",
          "List explicit origins in `allow_origins` and never combine `*` with `allow_credentials=True`."));
      }
      // Jinja autoescape disabled
      for (const { m, line } of matches(ctx, f, /autoescape\s*=\s*False/)) {
        findings.push(mk("DS-PY-005", "Template autoescaping disabled", "medium", "A03:2021", "CWE-79", f.rel, line, snippetAt(f, m.index),
          "Turning off autoescape means template variables are rendered as raw HTML — an XSS risk.",
          "Leave autoescaping on and mark only specific trusted values as safe."));
      }
      // Hardcoded host binding 0.0.0.0 with debug
      for (const { m, line } of matches(ctx, f, /verify\s*=\s*False/)) {
        findings.push(mk("DS-PY-006", "TLS certificate verification disabled (`verify=False`)", "high", "A07:2021", "CWE-295", f.rel, line, snippetAt(f, m.index),
          "`verify=False` on an outbound request disables TLS certificate checking, allowing man-in-the-middle interception.",
          "Remove `verify=False`; fix the underlying certificate trust problem instead."));
      }
    }

    return findings;
  },
};

function mk(
  ruleId: string, title: string, severity: Finding["severity"], owasp: string, cwe: string,
  file: string, line: number, snippet: string, description: string, remediation: string,
): Finding {
  return { ruleId, title, severity, confidence: "high", owasp, cwe, file, line, snippet, description, remediation };
}
