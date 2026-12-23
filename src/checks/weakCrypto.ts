import type { Check, Finding } from "../types.js";
import { codeFiles, matches, snippetAt } from "./helpers.js";

/** DS-CRYPTO: weak hashing for passwords and insecure randomness for tokens. */
export const weakCryptoCheck: Check = {
  id: "DS-CRYPTO",
  title: "Weak password hashing & insecure randomness",
  run(ctx): Finding[] {
    const findings: Finding[] = [];

    for (const f of codeFiles(ctx)) {
      // md5/sha1 used near "password"
      for (const { m, line } of matches(ctx, f, /\b(md5|sha1)\b/i)) {
        const near = f.text.slice(Math.max(0, m.index - 60), m.index + 60);
        if (/password|passwd|pwd|hash.*user|user.*hash/i.test(near)) {
          findings.push(mk("DS-CRYPTO-001", `Password hashed with ${m[1].toUpperCase()}`, "high", "CWE-916", f.rel, line, snippetAt(f, m.index),
            `${m[1].toUpperCase()} is fast and unsalted-by-default, so leaked hashes crack almost instantly.`,
            "Hash passwords with bcrypt, scrypt or Argon2, which are purpose-built and slow."));
        }
      }

      // Math.random() used for tokens/ids/secrets
      for (const { m, line } of matches(ctx, f, /Math\.random\s*\(\s*\)/)) {
        const near = f.text.slice(Math.max(0, m.index - 80), m.index + 20);
        if (/token|secret|password|otp|code|session|id\b|uuid|nonce|salt|key/i.test(near)) {
          findings.push(mk("DS-CRYPTO-002", "`Math.random()` used for a security value", "medium", "CWE-338", f.rel, line, snippetAt(f, m.index),
            "`Math.random()` is predictable and must not generate tokens, session ids, OTPs or secrets.",
            "Use `crypto.randomUUID()` or `crypto.randomBytes()` (Node) / `crypto.getRandomValues()` (browser)."));
        }
      }
    }

    return findings;
  },
};

function mk(
  ruleId: string, title: string, severity: Finding["severity"], cwe: string,
  file: string, line: number, snippet: string, description: string, remediation: string,
): Finding {
  return { ruleId, title, severity, confidence: "medium", owasp: "A02:2021", cwe, file, line, snippet, description, remediation };
}
