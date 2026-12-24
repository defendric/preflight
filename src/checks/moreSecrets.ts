import type { Check, Finding } from "../types.js";
import { matches, redactedSnippetAt } from "./helpers.js";

interface Pat { ruleId: string; name: string; re: RegExp; severity: Finding["severity"]; }

const PATTERNS: Pat[] = [
  { ruleId: "DS-SECRET-TWILIO", name: "Twilio account SID", re: /\bAC[0-9a-fA-F]{32}\b/, severity: "high" },
  { ruleId: "DS-SECRET-SENDGRID", name: "SendGrid API key", re: /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b/, severity: "high" },
  { ruleId: "DS-SECRET-MAILGUN", name: "Mailgun key", re: /\bkey-[0-9a-zA-Z]{32}\b/, severity: "high" },
  { ruleId: "DS-SECRET-FIREBASE", name: "Google/Firebase cloud messaging key", re: /\bAAAA[A-Za-z0-9_-]{7}:[A-Za-z0-9_-]{140,}\b/, severity: "high" },
  { ruleId: "DS-SECRET-NPM", name: "npm access token", re: /\bnpm_[A-Za-z0-9]{36}\b/, severity: "high" },
  { ruleId: "DS-SECRET-PYPI", name: "PyPI upload token", re: /\bpypi-AgEIcHlwaS[A-Za-z0-9_-]{10,}\b/, severity: "high" },
  { ruleId: "DS-SECRET-AZURE", name: "Azure storage key", re: /DefaultEndpointsProtocol=https;AccountName=[^;]+;AccountKey=[A-Za-z0-9+/=]{40,}/, severity: "critical" },
  { ruleId: "DS-SECRET-DISCORD", name: "Discord bot token", re: /\b[MN][A-Za-z0-9]{23}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27}\b/, severity: "high" },
  { ruleId: "DS-SECRET-SQUARE", name: "Square access token", re: /\bsq0atp-[A-Za-z0-9_-]{22}\b/, severity: "high" },
];

const CONN_STRINGS: Pat[] = [
  { ruleId: "DS-SECRET-PG", name: "Postgres connection string with password", re: /postgres(?:ql)?:\/\/[^:@\s]+:[^@\s]+@[^\s"'`]+/, severity: "high" },
  { ruleId: "DS-SECRET-MONGO", name: "MongoDB connection string with password", re: /mongodb(?:\+srv)?:\/\/[^:@\s]+:[^@\s]+@[^\s"'`]+/, severity: "high" },
  { ruleId: "DS-SECRET-MYSQL", name: "MySQL connection string with password", re: /mysql:\/\/[^:@\s]+:[^@\s]+@[^\s"'`]+/, severity: "high" },
  { ruleId: "DS-SECRET-REDIS", name: "Redis connection string with password", re: /redis:\/\/[^:@\s]*:[^@\s]+@[^\s"'`]+/, severity: "medium" },
];

/** DS-SECRET (extended): more provider keys and inline DB connection strings. */
export const moreSecretsCheck: Check = {
  id: "DS-SECRET2",
  title: "Provider API keys & database connection strings in source",
  run(ctx): Finding[] {
    const findings: Finding[] = [];
    const targets = ctx.files.filter((f) => f.rel !== "package-lock.json" && f.ext !== "md" && f.rel !== "pnpm-lock.yaml");

    for (const f of targets) {
      const inEnvFile = f.base.startsWith(".env");
      for (const p of [...PATTERNS, ...CONN_STRINGS]) {
        for (const { m, line } of matches(ctx, f, p.re)) {
          // In an .env file the connection string is expected; only flag if the file is committed/not ignored
          // (DS-ENV-001 already covers committed .env). Still flag provider keys hardcoded in real source.
          if (inEnvFile && CONN_STRINGS.includes(p)) continue;
          findings.push({
            ruleId: p.ruleId,
            title: `${p.name} in ${inEnvFile ? "env file" : "source"}`,
            severity: p.severity,
            confidence: "high",
            owasp: "A07:2021",
            cwe: "CWE-798",
            file: f.rel,
            line,
            snippet: redactedSnippetAt(f, m.index, m[0]),
            description: `A ${p.name.toLowerCase()} is present in \`${f.rel}\`. Anyone with this file (or the repo) can use the credential.`,
            remediation: "Move it to a runtime environment variable (never a public-prefixed one), rotate the exposed value, and remove it from git history.",
          });
        }
      }
    }
    return findings;
  },
};

/** DS-FILE: dangerous files that should never be in a repo. */
export const dangerousFilesCheck: Check = {
  id: "DS-FILE",
  title: "Sensitive files committed to the repository",
  run(ctx): Finding[] {
    const findings: Finding[] = [];
    const risky: Array<{ re: RegExp; name: string; sev: Finding["severity"]; why: string; fix: string }> = [
      { re: /(^|\/)id_rsa$|(^|\/)id_dsa$|(^|\/)id_ecdsa$|(^|\/)id_ed25519$/, name: "SSH private key", sev: "critical", why: "A private SSH key grants access to whatever it authenticates to.", fix: "Delete it from the repo, rotate the key pair, and purge git history." },
      { re: /\.pem$|\.pfx$|\.p12$|\.key$/, name: "Private key / certificate file", sev: "high", why: "Key and certificate material should never live in the repo.", fix: "Remove it, rotate the key, and load certs from secret storage at runtime." },
      { re: /\.sql$/, name: "SQL dump", sev: "low", why: "A committed database dump can contain real user data.", fix: "Keep dumps out of the repo; add them to .gitignore." },
      { re: /\.(bak|old|orig|save)$|~$/, name: "Backup file", sev: "low", why: "Backup files often contain secrets or old vulnerable code.", fix: "Delete backup files and ignore the pattern." },
      { re: /(^|\/)\.htpasswd$/, name: ".htpasswd file", sev: "medium", why: "Contains password hashes.", fix: "Remove and store credentials elsewhere." },
      { re: /(^|\/)dump\.rdb$/, name: "Redis dump", sev: "medium", why: "A Redis dump can contain session and cache data.", fix: "Remove and ignore it." },
    ];
    const sqlText = new Map(ctx.files.filter((f) => f.ext === "sql").map((f) => [f.rel, f.text]));
    for (const rel of ctx.allPaths) {
      if (rel.includes("node_modules/") || rel.includes(".git/")) continue;
      for (const r of risky) {
        if (r.re.test(rel)) {
          if (r.name === "SQL dump" && !looksLikeDump(rel, sqlText.get(rel))) continue;
          findings.push({
            ruleId: "DS-FILE-001",
            title: `${r.name} in repository`,
            severity: r.sev,
            confidence: "medium",
            owasp: "A05:2021",
            cwe: "CWE-538",
            file: rel,
            description: `\`${rel}\` looks like a ${r.name.toLowerCase()}. ${r.why}`,
            remediation: r.fix,
          });
        }
      }
    }
    // A committed .git directory served by the app (exposed via web root)
    if ([...ctx.allPaths].some((p) => p.startsWith("public/.git/") || p.startsWith("static/.git/") || p.startsWith("dist/.git/"))) {
      findings.push({
        ruleId: "DS-FILE-002",
        title: "`.git` directory inside a web-served folder",
        severity: "high",
        confidence: "medium",
        owasp: "A05:2021",
        cwe: "CWE-527",
        description: "A `.git` directory sits inside a publicly served folder. Attackers routinely download exposed `.git` to reconstruct your entire source and secrets.",
        remediation: "Remove the .git directory from served folders and block `/.git` at the web server / CDN.",
      });
    }
    return findings;
  },
};

/** Migrations, schemas and seeds belong in a repo; exported databases do not. */
function looksLikeDump(rel: string, text: string | undefined): boolean {
  if (text === undefined) return true; // not loaded: too large to be a hand-written migration
  if (/(PostgreSQL|MySQL|MariaDB) (database )?dump/i.test(text.slice(0, 2000))) return true;
  if (/(^|\/)(migrations?|drizzle)\//i.test(rel)) return false;
  if (/(dump|backup|export|snapshot)[^/]*\.sql$/i.test(rel)) return true;
  if (/(seed|fixture|sample|demo|test)/i.test(rel)) return false;
  return /insert\s+into\s+["`\w.]*(users|accounts|customers|patients|members)\b/i.test(text);
}
