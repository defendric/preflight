import type { Check, Finding } from "../types.js";
import { matches, snippetAt } from "./helpers.js";

/** DS-DEBUG: debug/production misconfiguration that leaks internals. */
export const debugConfigCheck: Check = {
  id: "DS-DEBUG",
  title: "Debug mode & framework production misconfiguration",
  run(ctx): Finding[] {
    const findings: Finding[] = [];

    for (const f of ctx.files) {
      // Django
      if (f.ext === "py") {
        for (const { m, line } of matches(ctx, f, /^\s*DEBUG\s*=\s*True\b/im)) {
          findings.push(mk("DS-DEBUG-001", "Django `DEBUG = True`", "high", f.rel, line, snippetAt(f, m.index),
            "Django runs with DEBUG on, which returns full stack traces, settings and SQL to anyone who triggers an error in production.",
            "Set `DEBUG = False` in production and drive it from an environment variable."));
        }
        for (const { m, line } of matches(ctx, f, /ALLOWED_HOSTS\s*=\s*\[\s*["']\*["']\s*\]/)) {
          findings.push(mk("DS-DEBUG-002", "Django `ALLOWED_HOSTS = ['*']`", "medium", f.rel, line, snippetAt(f, m.index),
            "Accepting any Host header enables cache poisoning and password-reset poisoning attacks.",
            "List your real domains in ALLOWED_HOSTS."));
        }
        for (const { m, line } of matches(ctx, f, /@csrf_exempt/)) {
          findings.push(mk("DS-DEBUG-003", "Django `@csrf_exempt` used", "medium", f.rel, line, snippetAt(f, m.index),
            "Disabling CSRF protection on a state-changing view lets a malicious site perform actions as the logged-in user.",
            "Remove @csrf_exempt, or protect the endpoint with a verified token / same-site auth instead."));
        }
        // Flask / generic debug=True on run
        for (const { m, line } of matches(ctx, f, /\.run\([^)]*debug\s*=\s*True/)) {
          findings.push(mk("DS-DEBUG-004", "Flask `debug=True` in app.run()", "high", f.rel, line, snippetAt(f, m.index),
            "Flask debug mode exposes the Werkzeug interactive debugger, which can allow remote code execution if reachable.",
            "Never run with debug=True in production; gate it behind an env var that is off by default."));
        }
      }

      // Next.js: leaving source maps / X-Powered-By on, or ignoring build errors
      if (/next\.config\.(js|mjs|ts)/.test(f.base)) {
        for (const { m, line } of matches(ctx, f, /ignoreBuildErrors\s*:\s*true|ignoreDuringBuilds\s*:\s*true/)) {
          findings.push(mk("DS-DEBUG-005", "Next.js build/type errors ignored", "low", f.rel, line, snippetAt(f, m.index),
            "`ignoreBuildErrors`/`ignoreDuringBuilds` ship code that failed type-checking or linting — a common source of latent security bugs in vibe-coded apps.",
            "Remove these flags and fix the underlying errors before shipping."));
        }
      }
    }

    return findings;
  },
};

function mk(
  ruleId: string,
  title: string,
  severity: Finding["severity"],
  file: string,
  line: number,
  snippet: string,
  description: string,
  remediation: string,
): Finding {
  return {
    ruleId,
    title,
    severity,
    confidence: "high",
    owasp: "A05:2021",
    cwe: "CWE-16",
    file,
    line,
    snippet,
    description,
    remediation,
  };
}
