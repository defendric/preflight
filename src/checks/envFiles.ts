import type { Check, Finding } from "../types.js";

/**
 * DS-ENV: .env files that will leak if committed, and NEXT_PUBLIC_/VITE_/
 * REACT_APP_ variables that put secrets in the browser bundle.
 */
export const envFilesCheck: Check = {
  id: "DS-ENV",
  title: "Environment file & public-env-var exposure",
  run(ctx): Finding[] {
    const findings: Finding[] = [];

    const ignored = new Set(
      ctx.gitignore.map((l) => l.replace(/^\/+/, "").replace(/\/+$/, "")),
    );
    const envIgnored =
      ignored.has(".env") ||
      ignored.has(".env*") ||
      ignored.has("*.env") ||
      // A .gitignore entry that actually targets .env files — not e.g. "environment/".
      ctx.gitignore.some((l) => /^\/?\.env(\.[*\w]+)?$|^\*?\.env$|^\.env\*/.test(l.replace(/\/+$/, "")));

    // 1) A real .env (not .env.example) present in the tree.
    for (const f of ctx.files) {
      if (!f.base.startsWith(".env")) continue;
      if (/\.(example|sample|template|dist)$/.test(f.base) || f.base === ".env.example") continue;

      const hasSecrets = /(?:key|secret|token|password|passwd|pwd|dsn|url)\s*=\s*\S/i.test(f.text);
      if (!envIgnored) {
        findings.push({
          ruleId: "DS-ENV-001",
          title: "`.env` file is not git-ignored",
          severity: hasSecrets ? "critical" : "high",
          confidence: "high",
          owasp: "A05:2021",
          cwe: "CWE-312",
          file: f.rel,
          description:
            `\`${f.rel}\` exists and \`.env\` is not listed in .gitignore. ` +
            "If this is committed to GitHub, every key, password and token in it becomes public — bots scrape new commits for exactly this within minutes.",
          remediation:
            "Add `.env` and `.env*.local` to .gitignore, then rotate every secret that was ever committed (a deleted commit still lives in git history). Commit a `.env.example` with blank values instead.",
          references: ["https://12factor.net/config"],
        });
      }
    }

    // 2) Public env vars holding secret-looking values (shipped to the browser).
    const publicPrefix = /\b(NEXT_PUBLIC_|VITE_|REACT_APP_|EXPO_PUBLIC_|PUBLIC_)([A-Z0-9_]*(KEY|SECRET|TOKEN|PASSWORD|PRIVATE|SERVICE_ROLE|API)[A-Z0-9_]*)\s*=\s*(\S+)/g;
    for (const f of ctx.files) {
      const scanThis = f.base.startsWith(".env") || f.ext === "ts" || f.ext === "js" || f.ext === "tsx" || f.ext === "jsx";
      if (!scanThis) continue;
      let m: RegExpExecArray | null;
      const rx = new RegExp(publicPrefix.source, "g");
      while ((m = rx.exec(f.text)) !== null) {
        const name = m[1] + m[2];
        const val = m[4];
        if (/^(["'`]?\s*)$/.test(val) || val.includes("your-") || val.includes("xxxx")) continue;
        findings.push({
          ruleId: "DS-ENV-002",
          title: `Secret-looking value in public env var \`${name}\``,
          severity: "high",
          confidence: "medium",
          owasp: "A05:2021",
          cwe: "CWE-200",
          file: f.rel,
          line: ctx.lineOf(f.text, m.index),
          snippet: `${name}=****`,
          description:
            `Any variable prefixed \`${m[1]}\` is inlined into the client-side JavaScript bundle and is readable by anyone who opens your site. \`${name}\` looks like it holds a secret.`,
          remediation:
            "If this value must stay secret, remove the public prefix and read it only in server code (API route / server action / backend). Only truly public values (a publishable/anon key, a public URL) belong in a public-prefixed variable.",
        });
      }
    }

    return findings;
  },
};
