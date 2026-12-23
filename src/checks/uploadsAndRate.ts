import type { Check, Finding } from "../types.js";
import { codeFiles, matches, snippetAt } from "./helpers.js";

/** DS-UP: file-upload handling and missing rate limiting on auth routes. */
export const uploadsAndRateCheck: Check = {
  id: "DS-UP",
  title: "File uploads & missing rate limiting",
  run(ctx): Finding[] {
    const findings: Finding[] = [];

    // multer without limits / fileFilter
    for (const f of codeFiles(ctx)) {
      for (const { m, line } of matches(ctx, f, /multer\s*\(\s*\{[\s\S]{0,200}?\}\s*\)|multer\s*\(\s*\)/)) {
        const block = m[0];
        if (!/limits\s*:/.test(block) || !/fileFilter\s*:/.test(block)) {
          findings.push({
            ruleId: "DS-UP-001",
            title: "File upload without size/type limits",
            severity: "medium",
            confidence: "medium",
            owasp: "A04:2021",
            cwe: "CWE-434",
            file: f.rel,
            line,
            snippet: snippetAt(f, m.index, 120),
            description: "A multer upload handler sets no `limits` and/or no `fileFilter`, so users can upload huge files (DoS) or dangerous file types.",
            remediation: "Set `limits.fileSize`, restrict accepted MIME types with `fileFilter`, store uploads outside the web root, and generate server-side filenames.",
          });
        }
      }
    }

    // Missing rate limit on an Express login/auth route.
    if (ctx.stacks.has("express")) {
      const usesLimiter = ctx.files.some((f) => /express-rate-limit|rate-limiter-flexible|@upstash\/ratelimit|fastify-rate-limit/.test(f.text));
      const hasLoginRoute = ctx.files.some((f) => /app\.(post|put)\s*\(\s*["'`][^"'`]*(login|signin|sign-in|auth|register|signup|reset|forgot|otp)/i.test(f.text));
      if (hasLoginRoute && !usesLimiter) {
        const f = ctx.files.find((x) => /app\.(post|put)\s*\(\s*["'`][^"'`]*(login|signin|auth|register|signup|reset|forgot|otp)/i.test(x.text))!;
        const idx = f.text.search(/app\.(post|put)\s*\(\s*["'`][^"'`]*(login|signin|auth|register|signup|reset|forgot|otp)/i);
        findings.push({
          ruleId: "DS-UP-002",
          title: "No rate limiting on authentication routes",
          severity: "medium",
          confidence: "low",
          owasp: "A07:2021",
          cwe: "CWE-307",
          file: f.rel,
          line: ctx.lineOf(f.text, Math.max(0, idx)),
          snippet: idx >= 0 ? snippetAt(f, idx) : undefined,
          description: "Login/registration/reset routes are present but no rate-limiting middleware was found. Without it, attackers can brute-force passwords and OTPs or spam account creation.",
          remediation: "Add `express-rate-limit` (or similar) to auth endpoints, plus lockout/backoff after repeated failures.",
        });
      }
    }

    return findings;
  },
};
