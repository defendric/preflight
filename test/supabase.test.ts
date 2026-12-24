import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { scan } from "../src/scanner.js";

const PKG = '{"dependencies":{"next":"15.0.0","@supabase/supabase-js":"2.0.0"}}';

function scanFiles(files: Record<string, string>) {
  const dir = mkdtempSync(join(tmpdir(), "preflight-"));
  try {
    for (const [rel, text] of Object.entries({ "package.json": PKG, ...files })) {
      mkdirSync(dirname(join(dir, rel)), { recursive: true });
      writeFileSync(join(dir, rel), text);
    }
    return scan(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
const rule = (r: ReturnType<typeof scan>, id: string) => r.findings.filter((f) => f.ruleId === id);
const jwt = (role: string) =>
  ["eyJhbGciOiJIUzI1NiJ9", Buffer.from(JSON.stringify({ iss: "supabase", role })).toString("base64url"), "fakesignature"].join(".");

test("a correctly built Next.js + Supabase app is ready to ship", () => {
  const r = scan(fileURLToPath(new URL("../fixtures/safe-supabase-app", import.meta.url)));
  assert.deepEqual(r.findings.map((f) => `${f.ruleId} ${f.file}`), []);
  assert.equal(r.score, 100);
});

test("service_role in a client component is still critical", () => {
  const r = scanFiles({ "app/panel.tsx": '"use client";\nconst k = process.env.SUPABASE_SERVICE_ROLE_KEY;\n' });
  assert.equal(rule(r, "DS-SUPA-001")[0]?.severity, "critical");
});

test("service_role behind a public prefix is critical, even in a route", () => {
  const r = scanFiles({ "app/api/x/route.ts": "const k = process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY;\n" });
  assert.equal(rule(r, "DS-SUPA-001")[0]?.severity, "critical");
});

test("service_role in a component folder is high", () => {
  const r = scanFiles({ "components/Admin.tsx": "const k = process.env.SUPABASE_SERVICE_ROLE_KEY;\n" });
  assert.equal(rule(r, "DS-SUPA-001")[0]?.severity, "high");
});

test("a hardcoded service_role key in a shared module is high", () => {
  const r = scanFiles({ "lib/db.ts": `const SUPABASE_SERVICE_ROLE_KEY = "${jwt("service_role")}";\n` });
  assert.equal(rule(r, "DS-SUPA-001")[0]?.severity, "high");
  assert.equal(rule(r, "DS-SECRET-JWT")[0]?.severity, "critical");
});

test("service_role in an unmarked shared module is only a low-confidence nudge", () => {
  const r = scanFiles({ "lib/admin.ts": "const k = process.env.SUPABASE_SERVICE_ROLE_KEY;\n" });
  assert.equal(rule(r, "DS-SUPA-001")[0]?.severity, "low");
  assert.notEqual(r.grade, "DO NOT SHIP");
});

test("a service_role key pasted into an anon variable is still flagged", () => {
  const env = (role: string) => scanFiles({ ".gitignore": ".env*\n", ".env.local": `NEXT_PUBLIC_SUPABASE_ANON_KEY=${jwt(role)}\n` });
  assert.equal(rule(env("service_role"), "DS-ENV-002").length, 1);
  assert.equal(rule(env("anon"), "DS-ENV-002").length, 0);
});

test("a tracked .env is critical only when it holds a secret", () => {
  const sev = (text: string) => rule(scanFiles({ ".env": text }), "DS-ENV-001")[0]?.severity;
  assert.equal(sev(`VITE_SUPABASE_URL=https://x.supabase.co\nVITE_SUPABASE_ANON_KEY="${jwt("anon")}"\nOPENAI_API_KEY=\n`), "medium");
  assert.equal(sev("OPENAI_API_KEY=realvalue123\n"), "critical");
  assert.equal(sev("DATABASE_URL=postgres://app:hunter22@db/prod\n"), "critical");
  assert.equal(sev(`VITE_SUPABASE_ANON_KEY=${jwt("service_role")}\n`), "critical");
});

test("migrations are not database dumps, real dumps still are", () => {
  const r = scanFiles({
    "supabase/migrations/001.sql": "create table a (id int);\n",
    "db/schema.sql": "create table a (id int);\n",
    "prod-backup.sql": "insert into a values (1);\n",
    "data.sql": "--\n-- PostgreSQL database dump\n--\n",
  });
  assert.deepEqual(rule(r, "DS-FILE-001").map((f) => f.file).sort(), ["data.sql", "prod-backup.sql"]);
});

const LITERAL = `const SUPABASE_SERVICE_ROLE_KEY = "${jwt("service_role")}";\n`;
const REF = "process.env.SUPABASE_SERVICE_ROLE_KEY";
const EXPOSED: Array<[name: string, files: Record<string, string>, severity: string]> = [
  ["monorepo component with the key hardcoded", { "package.json": '{"dependencies":{"@supabase/supabase-js":"2"}}', "apps/web/package.json": '{"dependencies":{"react":"19"}}', "apps/web/components/Admin.tsx": LITERAL }, "critical"],
  ["plain public script with the key hardcoded", { "package.json": '{"dependencies":{"@supabase/supabase-js":"2"}}', "public/app.js": LITERAL }, "critical"],
  ["components/jobs is not a server folder", { "src/components/jobs/JobAdmin.tsx": LITERAL }, "critical"],
  ["page passing the key as a prop", { "app/page.tsx": `export default () => <Panel k={${REF}} />;\n` }, "critical"],
  ["page passing the key through a variable", { "app/page.tsx": `const k = ${REF};\nexport default () => <Panel k={k} />;\n` }, "critical"],
  ["next.config env block", { "next.config.js": `module.exports = { env: { K: ${REF} } };\n` }, "high"],
  ["Angular environment file", { "src/environments/environment.ts": `export const environment = { SUPABASE_SERVICE_ROLE_KEY: "${jwt("service_role")}" };\n` }, "high"],
  ["Nuxt public runtime config", { "nuxt.config.ts": `export default { runtimeConfig: { public: { k: ${REF} } } };\n` }, "high"],
];
for (const [name, files, severity] of EXPOSED) {
  test(`service_role exposure: ${name}`, () => {
    assert.equal(rule(scanFiles(files), "DS-SUPA-001")[0]?.severity, severity);
  });
}

test("service_role in ordinary server files is not reported", () => {
  for (const file of ["app/api/client/route.ts", "pages/api/x.ts", "supabase/functions/sync/index.ts", "server/db.ts", "scripts/seed.ts", "app/admin/page.tsx"]) {
    assert.equal(rule(scanFiles({ [file]: `const k = ${REF};\n` }), "DS-SUPA-001").length, 0, file);
  }
  const nuxt = `export default { runtimeConfig: { k: ${REF}, public: { url: "" } } };\n`;
  assert.equal(rule(scanFiles({ "nuxt.config.ts": nuxt }), "DS-SUPA-001").length, 0);
});

test("a tracked .env is critical for secrets under any name", () => {
  const live = "sk_" + "live_" + "a1B2c3D4e5F6g7H8";
  const hook = "https://hooks.slack" + ".com/services/T0/B0/abc";
  for (const text of ["SMTP_PASS=hunter22x\n", `SUPABASE_SERVICE_ROLE=${jwt("service_role")}\n`, `STRIPE_SK=${live}\n`, `PAY=${live}\n`, `NOTIFY_URL=${hook}\n`]) {
    assert.equal(rule(scanFiles({ ".env": text }), "DS-ENV-001")[0]?.severity, "critical", text.split("=")[0]);
  }
  const key = "sk-" + "proj-" + "a1B2c3D4e5F6g7H8i9J0k1";
  assert.equal(rule(scanFiles({ ".gitignore": ".env*\n", ".env.local": `NEXT_PUBLIC_KEY=${key}\n` }), "DS-ENV-002").length, 1);
});

test("a huge hex line in a Supabase project stays fast", () => {
  const start = Date.now();
  scanFiles({ "lib/blob.js": `const b = "${"0123456789abcdef".repeat(50_000)}";\n` });
  assert.ok(Date.now() - start < 3000, `${Date.now() - start}ms`);
});
