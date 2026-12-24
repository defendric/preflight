import type { Check, Finding } from "../types.js";
import { hasSecretShape } from "../scrub.js";
import { jwtRole, PUBLIC_PREFIX } from "./helpers.js";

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

      const hasSecrets = holdsSecret(f.text);
      if (!envIgnored) {
        findings.push({
          ruleId: "DS-ENV-001",
          title: "`.env` file is not git-ignored",
          severity: hasSecrets ? "critical" : "medium",
          confidence: "high",
          owasp: "A05:2021",
          cwe: "CWE-312",
          file: f.rel,
          description:
            `\`${f.rel}\` exists and \`.env\` is not listed in .gitignore. ` +
            (hasSecrets
              ? "If this is committed to GitHub, every key, password and token in it becomes public — bots scrape new commits for exactly this within minutes."
              : "It holds no obvious secret today, but the next key someone adds to it would be committed too."),
          remediation:
            "Add `.env` and `.env*.local` to .gitignore, then rotate every secret that was ever committed (a deleted commit still lives in git history). Commit a `.env.example` with blank values instead.",
          references: ["https://12factor.net/config"],
        });
      }
    }

    // 2) Public env vars holding secret-looking values (shipped to the browser).
    const publicPrefix = /\b(NEXT_PUBLIC_|NUXT_PUBLIC_|VITE_|REACT_APP_|EXPO_PUBLIC_|GATSBY_|PUBLIC_)([A-Z0-9_]*(KEY|SECRET|TOKEN|PASSWORD|PRIVATE|SERVICE_ROLE|API)[A-Z0-9_]*)\s*=\s*(\S+)/g;
    for (const f of ctx.files) {
      const scanThis = f.base.startsWith(".env") || f.ext === "ts" || f.ext === "js" || f.ext === "tsx" || f.ext === "jsx";
      if (!scanThis) continue;
      let m: RegExpExecArray | null;
      const rx = new RegExp(publicPrefix.source, "g");
      while ((m = rx.exec(f.text)) !== null) {
        const name = m[1] + m[2];
        const val = m[4];
        if (/^(["'`]?\s*)$/.test(val) || val.includes("your-") || val.includes("xxxx")) continue;
        if (isPublicByDesign(name, val)) continue;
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

/** Values that are secret whatever the variable is called. */
function isSecretValue(value: string): boolean {
  if (jwtRole(value) === "service_role") return true;
  if (/:\/\/[^\s/@]*:[^\s/]+@/.test(value)) return true; // URL with a password
  if (/hooks\.slack\.com\/|discord(app)?\.com\/api\/webhooks\/|api\.telegram\.org\/bot/.test(value)) return true;
  // JWTs are judged by role above; Google browser keys are judged by variable name.
  return hasSecretShape(value.replace(/\beyJ[\w.-]+|\bAIza[\w-]+/g, ""));
}

/** Values the vendor intends for the browser: Supabase anon keys, publishable keys, site keys, plain URLs. */
function isPublicByDesign(name: string, value: string): boolean {
  // The label can lie: a service_role key pasted into an "anon" variable is still a leak.
  if (isSecretValue(value)) return false;
  const bare = name.replace(PUBLIC_PREFIX, "");
  if (/SECRET|PRIVATE|PASS|SERVICE_ROLE/.test(bare)) return false;
  if (/ANON|PUBLISHABLE|PUBLIC_KEY|SITE_KEY/.test(bare)) return true;
  if (/^["'`]?(pk_(live|test)_|sb_publishable_)/.test(value)) return true;
  // NEXT_PUBLIC_API_URL and friends.
  return /_(URL|URI|HOST|ENDPOINT|DOMAIN|VERSION)$/.test(name);
}

/** True when an env file assigns a real-looking value to a secret-looking name. */
function holdsSecret(text: string): boolean {
  for (const raw of text.split(/\r?\n/)) {
    const m = /^\s*(?:export\s+)?([A-Za-z_]\w*)\s*=\s*(.*)$/.exec(raw);
    if (!m) continue;
    const name = m[1].toUpperCase();
    const value = m[2].replace(/^(["'])(.*)\1.*$/, "$2").replace(/^#.*$|\s+#.*$/, "").trim();
    if (!value || /your[-_]|xxxx|changeme|placeholder|^<.*>$|^(true|false|\d{1,3})$/i.test(value)) continue;
    if (isSecretValue(value)) return true;
    if (!/KEY|SECRET|TOKEN|(?<!BY)PASS|PWD|DSN|CREDENTIAL|SERVICE_ROLE|WEBHOOK|(^|_)(SK|PW)$/.test(name)) continue;
    if (!isPublicByDesign(name, value)) return true;
  }
  return false;
}
