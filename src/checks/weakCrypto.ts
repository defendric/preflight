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

      // Broken/weak ciphers and modes.
      for (const { m, line } of matches(ctx, f, /\b(DES|RC4|RC2|BLOWFISH)\b|["'`](des|rc4|des-ede3|aes-\d+-ecb)["'`]/i)) {
        findings.push(mk("DS-CRYPTO-003", `Weak or broken cipher (${m[0].replace(/["'`]/g, "")})`, "high", "CWE-327", f.rel, line, snippetAt(f, m.index),
          "DES, RC4 and ECB mode are broken or leak patterns in ciphertext and must not be used.",
          "Use AES-256-GCM (authenticated encryption) with a unique random IV per message."));
      }
      // Node createCipher (no IV, deprecated).
      for (const { m, line } of matches(ctx, f, /crypto\.createCipher\s*\(/)) {
        findings.push(mk("DS-CRYPTO-004", "`crypto.createCipher` (deprecated, no IV)", "medium", "CWE-327", f.rel, line, snippetAt(f, m.index),
          "`createCipher` derives a key insecurely and uses no IV, producing weak, deterministic ciphertext.",
          "Use `crypto.createCipheriv` with a random IV, or a vetted library."));
      }
      // bcrypt rounds too low.
      for (const { m, line } of matches(ctx, f, /bcrypt\.(?:hash|genSalt)(?:Sync)?\s*\([^,)]*,\s*([0-9])\s*[,)]/)) {
        if (Number(m[1]) < 10) {
          findings.push(mk("DS-CRYPTO-005", `bcrypt cost factor too low (${m[1]})`, "low", "CWE-916", f.rel, line, snippetAt(f, m.index),
            "A bcrypt cost factor below 10 hashes passwords too fast, making brute-force cheaper.",
            "Use a cost factor of at least 10–12."));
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
