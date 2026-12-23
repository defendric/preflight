import type { Check, Finding } from "../types.js";
import { codeFiles, matches, snippetAt } from "./helpers.js";

/** DS-JWT: JWT handling mistakes — `none` algorithm, verification disabled. */
export const jwtAuthCheck: Check = {
  id: "DS-JWT",
  title: "JWT verification weaknesses",
  run(ctx): Finding[] {
    const findings: Finding[] = [];

    for (const f of codeFiles(ctx)) {
      for (const { m, line } of matches(ctx, f, /algorithm[s]?\s*[:=]\s*\[?\s*["'`]none["'`]/i)) {
        findings.push(mk("DS-JWT-001", "JWT `none` algorithm allowed", "critical", f.rel, line, snippetAt(f, m.index),
          "Accepting the `none` algorithm means a token needs no valid signature — an attacker can forge any token, including an admin's.",
          "Pin verification to a strong algorithm (e.g. HS256/RS256) and never include `none` in the allowed list."));
      }
      // jwt.decode used where verification is expected (no verify)
      for (const { m, line } of matches(ctx, f, /jwt\.decode\s*\(/)) {
        const near = f.text.slice(m.index, m.index + 120);
        if (!/verify/i.test(near)) {
          findings.push(mk("DS-JWT-002", "JWT decoded without verifying the signature", "high", f.rel, line, snippetAt(f, m.index),
            "`jwt.decode` (without verify) reads the token's claims but does not check the signature, so the contents cannot be trusted.",
            "Use `jwt.verify(token, secret, { algorithms: [...] })` and act only on verified claims."));
        }
      }
      // verify disabled explicitly
      for (const { m, line } of matches(ctx, f, /verify_signature\s*[:=]\s*False|verify\s*[:=]\s*false/i)) {
        findings.push(mk("DS-JWT-003", "Signature verification disabled", "high", f.rel, line, snippetAt(f, m.index),
          "Token/signature verification is explicitly turned off, so forged or tampered tokens will be accepted.",
          "Remove the flag and verify signatures on every request."));
      }
    }

    return findings;
  },
};

function mk(
  ruleId: string, title: string, severity: Finding["severity"],
  file: string, line: number, snippet: string, description: string, remediation: string,
): Finding {
  return { ruleId, title, severity, confidence: "high", owasp: "A02:2021", cwe: "CWE-347", file, line, snippet, description, remediation };
}
