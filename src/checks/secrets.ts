import type { Check, Finding } from "../types.js";
import { jwtRole, matches, redactedSnippetAt } from "./helpers.js";

interface SecretPattern {
  ruleId: string;
  name: string;
  re: RegExp;
  severity: Finding["severity"];
}

const PATTERNS: SecretPattern[] = [
  { ruleId: "DS-SECRET-AWS", name: "AWS access key id", re: /\bAKIA[0-9A-Z]{16}\b/, severity: "critical" },
  { ruleId: "DS-SECRET-PRIVKEY", name: "Private key block", re: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----/, severity: "critical" },
  { ruleId: "DS-SECRET-STRIPE", name: "Stripe secret key", re: /\bsk_live_[0-9a-zA-Z]{16,}\b/, severity: "critical" },
  { ruleId: "DS-SECRET-OPENAI", name: "OpenAI / provider API key", re: /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/, severity: "high" },
  { ruleId: "DS-SECRET-GITHUB", name: "GitHub token", re: /\bgh[pousr]_[A-Za-z0-9]{36,}\b/, severity: "high" },
  { ruleId: "DS-SECRET-GOOGLE", name: "Google API key", re: /\bAIza[0-9A-Za-z_-]{35}\b/, severity: "high" },
  { ruleId: "DS-SECRET-SLACK", name: "Slack token", re: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/, severity: "high" },
  { ruleId: "DS-SECRET-SUPABASE", name: "Supabase secret key", re: /\bsb_secret_[A-Za-z0-9_-]{16,}/, severity: "critical" },
  { ruleId: "DS-SECRET-JWT", name: "Hardcoded JWT", re: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/, severity: "medium" },
  { ruleId: "DS-SECRET-SUPABASE-SR", name: "Supabase service_role JWT", re: /service_role/, severity: "info" }, // refined below
];

/** DS-SECRET: hardcoded credentials and private keys in source. */
export const secretsCheck: Check = {
  id: "DS-SECRET",
  title: "Hardcoded secrets & private keys in source",
  run(ctx): Finding[] {
    const findings: Finding[] = [];
    const targets = ctx.files.filter(
      (f) => !f.base.startsWith(".env") && f.rel !== "package-lock.json" && f.ext !== "md",
    );

    for (const f of targets) {
      for (const p of PATTERNS) {
        if (p.ruleId === "DS-SECRET-SUPABASE-SR") continue; // handled in supabase check
        for (const { m, line } of matches(ctx, f, p.re)) {
          const serviceRole = p.ruleId === "DS-SECRET-JWT" && jwtRole(m[0]) === "service_role";
          findings.push({
            ruleId: p.ruleId,
            title: `${serviceRole ? "Supabase service-role key" : p.name} hardcoded in source`,
            severity: serviceRole ? "critical" : p.severity,
            confidence: p.ruleId === "DS-SECRET-OPENAI" ? "medium" : "high",
            owasp: "A07:2021",
            cwe: "CWE-798",
            file: f.rel,
            line,
            snippet: redactedSnippetAt(f, m.index, m[0]),
            description:
              `A ${p.name.toLowerCase()} appears directly in \`${f.rel}\`. Hardcoded credentials get committed, shared and leaked; anyone with the source has the key.`,
            remediation:
              "Move the value into an environment variable loaded at runtime (never a public-prefixed one), rotate the exposed credential immediately, and purge it from git history.",
          });
        }
      }

      // Generic assignment of a long opaque string to a secret-named variable.
      const assign = /(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key)\s*[:=]\s*["'`]([^"'`\s]{12,})["'`]/gi;
      let m: RegExpExecArray | null;
      while ((m = assign.exec(f.text)) !== null) {
        const val = m[1];
        if (/process\.env|import\.meta\.env|os\.environ|getenv|your[-_]|example|placeholder|xxxx|changeme|<.*>/i.test(val)) continue;
        if (/^[a-z0-9_.-]+$/i.test(val) === false) continue;
        findings.push({
          ruleId: "DS-SECRET-GENERIC",
          title: "Credential assigned a hardcoded literal",
          severity: "high",
          confidence: "low",
          owasp: "A07:2021",
          cwe: "CWE-798",
          file: f.rel,
          line: ctx.lineOf(f.text, m.index),
          snippet: redactedSnippetAt(f, m.index, val),
          description:
            `A secret-named field in \`${f.rel}\` is set to a hardcoded string rather than read from the environment.`,
          remediation:
            "Read the value from an environment variable at runtime and rotate it if it was ever committed.",
        });
      }
    }
    return findings;
  },
};
