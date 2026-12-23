import type { Check, Finding } from "../types.js";

/** DS-HDR: missing baseline security headers configuration. */
export const securityHeadersCheck: Check = {
  id: "DS-HDR",
  title: "Missing security headers configuration",
  run(ctx): Finding[] {
    const findings: Finding[] = [];

    // Express app without helmet.
    if (ctx.stacks.has("express")) {
      const usesHelmet = ctx.files.some((f) => /require\(["']helmet["']\)|from\s+["']helmet["']|helmet\s*\(/.test(f.text));
      if (!usesHelmet) {
        findings.push({
          ruleId: "DS-HDR-001",
          title: "Express app is not using `helmet`",
          severity: "medium",
          confidence: "medium",
          owasp: "A05:2021",
          cwe: "CWE-693",
          description:
            "This Express app does not appear to use `helmet`, so it ships without baseline protective headers (CSP, X-Content-Type-Options, HSTS, frame options). That leaves it open to clickjacking, MIME sniffing and mixed-content downgrade.",
          remediation: "Install `helmet` and add `app.use(helmet())` early in the middleware chain, then tune the Content-Security-Policy for your app.",
          references: ["https://helmetjs.github.io/"],
        });
      }
    }

    // Next.js without a headers() config or middleware setting security headers.
    if (ctx.stacks.has("nextjs")) {
      const cfg = ctx.files.find((f) => /^next\.config\.(js|mjs|ts)$/.test(f.base));
      const setsHeaders =
        (cfg && /headers\s*\(\s*\)|async\s+headers/.test(cfg.text)) ||
        ctx.files.some((f) => /middleware\.(t|j)sx?$/.test(f.base) && /(Content-Security-Policy|X-Frame-Options|Strict-Transport-Security|headers\.set)/i.test(f.text));
      if (!setsHeaders) {
        findings.push({
          ruleId: "DS-HDR-002",
          title: "Next.js app sets no security headers",
          severity: "low",
          confidence: "medium",
          owasp: "A05:2021",
          cwe: "CWE-693",
          file: cfg?.rel,
          description:
            "No `headers()` block in next.config and no middleware setting security headers was found. The app ships without a Content-Security-Policy, HSTS or frame protection.",
          remediation: "Add an `async headers()` block to next.config (or set headers in middleware) with CSP, X-Frame-Options/ frame-ancestors, Strict-Transport-Security and X-Content-Type-Options.",
          references: ["https://nextjs.org/docs/app/api-reference/config/next-config-js/headers"],
        });
      }
    }

    return findings;
  },
};
