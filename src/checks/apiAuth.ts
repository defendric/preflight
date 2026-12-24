import type { Check, Finding } from "../types.js";
import { CODE_EXT } from "../scrub.js";
import { snippetAt } from "./helpers.js";

/**
 * DS-AUTH: Next.js API route handlers / server actions that mutate data but
 * show no sign of an authentication or authorization check. Heuristic, so
 * these are reported at medium/low confidence.
 */
export const apiAuthCheck: Check = {
  id: "DS-AUTH",
  title: "API routes without an apparent auth check",
  run(ctx): Finding[] {
    if (!ctx.stacks.has("nextjs") && !ctx.stacks.has("express") && !ctx.stacks.has("node")) return [];
    const findings: Finding[] = [];

    const AUTH_HINT = /(auth|session|getUser|getToken|currentUser|requireUser|verifyToken|clerk|next-auth|authOptions|jwt|bearer|isAuthenticated|supabase\.auth|withAuth|ensureAuth|guard|middleware)/i;
    const MUTATION = /\b(prisma|db|supabase|sql|knex|mongoose|collection|model)\b[\s\S]{0,40}\.(create|update|delete|insert|remove|destroy|upsert|deleteMany|updateMany)/i;

    for (const f of ctx.files) {
      const isRouteHandler =
        /\/route\.(t|j)sx?$/.test(f.rel) || // Next app router
        /\/pages\/api\//.test(f.rel) || // Next pages api
        /\/api\//.test(f.rel);
      if (!isRouteHandler) continue;

      const handlesWrite = /\b(POST|PUT|PATCH|DELETE)\b/.test(f.text) || MUTATION.test(f.text);
      if (!handlesWrite) continue;
      if (AUTH_HINT.test(f.text)) continue; // some auth signal present — skip

      // Find the first mutating or exported-method line to anchor the finding.
      const anchor = f.text.search(/export\s+(async\s+)?function\s+(POST|PUT|PATCH|DELETE)|export\s+const\s+(POST|PUT|PATCH|DELETE)|app\.(post|put|patch|delete)/i);
      const idx = anchor >= 0 ? anchor : 0;

      findings.push({
        ruleId: "DS-AUTH-001",
        title: "Data-changing API route with no visible auth check",
        severity: "high",
        confidence: "low",
        owasp: "A01:2021",
        cwe: "CWE-862",
        file: f.rel,
        line: ctx.lineOf(f.text, idx),
        snippet: CODE_EXT.has(f.ext) ? snippetAt(f, idx, 140) : undefined,
        description:
          `\`${f.rel}\` handles a write (POST/PUT/PATCH/DELETE) or a database mutation but contains no obvious authentication or authorization check. Missing access control on write endpoints is the #1 web risk (OWASP A01) and extremely common in AI-generated code.`,
        remediation:
          "Verify the caller's session at the top of the handler and confirm they are allowed to act on that specific resource (not just logged in). If this endpoint is intentionally public, add a comment noting it so this check can be suppressed.",
        references: ["https://owasp.org/Top10/A01_2021-Broken_Access_Control/"],
      });
    }

    return findings;
  },
};
