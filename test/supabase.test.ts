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
  ["route returning the key", { "app/api/x/route.ts": `export const GET = () => Response.json({ key: ${REF} });\n` }, "critical"],
  ["express handler returning the key", { "server/x.js": `app.get("/k", (req, res) => res.status(200).json({ key: ${REF} }));\n` }, "critical"],
  ["route returning the key through a variable", { "app/api/x/route.ts": `const key = ${REF};\nexport const GET = () => Response.json({ key });\n` }, "high"],
  ["page passing the key in a multi-line prop", { "app/page.tsx": `export default () => (\n  <Panel\n    onX={() => go()}\n    k={\n      ${REF}\n    }\n  />\n);\n` }, "critical"],
  ["page spreading an object that holds the key", { "app/page.tsx": `const cfg = {\n  url: process.env.URL!,\n  key: ${REF},\n};\nexport default () => <Panel {...cfg} />;\n` }, "critical"],
  ["page printing the key", { "app/page.tsx": `export default () => <p>{${REF}}</p>;\n` }, "critical"],
  ["getServerSideProps returning the key", { "pages/a.tsx": `export async function getServerSideProps() {\n  return { props: { key: ${REF} } };\n}\n` }, "critical"],
  ["route returning the key inside a header string", { "app/api/x/route.ts": "export const GET = () => Response.json({ h: `Bearer ${" + REF + "}` });\n" }, "critical"],
  ["response body built with JSON.stringify", { "app/api/x/route.ts": `export const GET = () => new Response(JSON.stringify({ a: { key: ${REF} } }));\n` }, "critical"],
  ["props after an early return", { "pages/a.tsx": `export async function getServerSideProps(ctx) {\n  if (!ctx.user) return { props: {} };\n  const k = ${REF};\n  return { props: { k } };\n}\n` }, "high"],
  ["SvelteKit load returning the key", { "src/routes/+layout.server.ts": `export const load: LayoutServerLoad = async ({ locals }) => {\n  if (locals.user) {\n    return { key: ${REF} };\n  }\n};\n` }, "critical"],
  ["Nuxt event handler returning the key", { "server/api/a.get.ts": `export default defineEventHandler(async (event) => {\n  return { key: ${REF} };\n});\n` }, "critical"],
  ["Nuxt event handler, short form", { "server/api/a.get.ts": `export default defineEventHandler(() => ({ key: ${REF} }));\n` }, "critical"],
  ["server action returning the key", { "app/actions.ts": `"use server";\nexport async function getConfig(): Promise<Config> {\n  return { key: ${REF} };\n}\n` }, "critical"],
  ["inline server action returning the key", { "app/page.tsx": `async function get() {\n  "use server";\n  return ${REF};\n}\n` }, "critical"],
  ["Remix loader returning the key", { "app/root.tsx": `export async function loader({ request }: LoaderFunctionArgs) {\n  return { ENV: { KEY: ${REF} } };\n}\n` }, "critical"],
  ["loader returning the key through a variable", { "app/root.tsx": `export const loader = async () => {\n  const k = ${REF};\n  return { k };\n};\n` }, "high"],
  ["Hono text response", { "src/index.ts": `app.get("/k", (c) => c.text(${REF}));\n` }, "critical"],
  ["Nuxt public env var", { "server/a.ts": "const k = process.env.NUXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY;\n" }, "critical"],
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

test("server code that uses the key without sending it anywhere is not reported", () => {
  const files: Record<string, string> = {
    "supabase/functions/a/index.ts": `const cfg={key:${REF}}\nserve(() => new Response("ok"));\n`,
    "lib/a.ts": `import "server-only";\nconst cfg={key:${REF}}\n`,
    "app/api/a/route.ts": `const key = ${REF};\nif (!key) return Response.json({ error: "no key set" });\nconst db = createClient(url, key);\nreturn Response.json({ ok: !!key, key: row.key });\n`,
    "app/api/b/route.ts": `return Response.json({ error: "SUPABASE_SERVICE_ROLE_KEY is not set" });\n`,
    "app/api/c/route.ts": `return Response.json(await createClient(url, ${REF}).from("a").select());\n`,
    "app/page.tsx": `const hasKey = !!${REF};\nexport default () => <Status ok={hasKey} />;\n`,
    "app/b/page.tsx": `export default () => <Status ok={!!${REF}} />;\n`,
    "app/c/page.tsx": `const db = createClient(url, ${REF});\nexport default async () => <List rows={await db.from("a").select()} />;\n`,
    "app/d/page.tsx": `export default () => (\n  <form action={async () => { "use server"; const db = createClient(url, ${REF}!); await db.from("a").insert({}); }}>\n  </form>\n);\n`,
    "app/e/page.tsx": `export default async () => <List items={await getUsers(${REF}!)} />;\n`,
    "app/f/page.tsx": `export default () => <p>{${REF} ? "configured" : "missing"}</p>;\n`,
    "app/g/page.tsx": `const cfg = { url: process.env.URL, key: ${REF} };\nexport default () => <Panel url={cfg.url} />;\n`,
    "app/api/d/route.ts": `return Response.json({ db: ${REF} !== undefined, ok: ${REF} ? "set" : "missing" });\n`,
    "app/api/e/route.ts": `const r = await fetch(url, { headers: { apikey: ${REF}! } });\nreturn Response.json(await r.json());\n`,
    "app/h/page.tsx": `const key = ${REF};\nconst db = createClient(url, key);\nexport default () => <ul>{Object.entries(rows).map(([key, v]) => <li key={key}>{v}</li>)}</ul>;\n`,
    "app/actions.ts": `"use server";\nfunction admin() {\n  return createClient(url, ${REF});\n}\nexport async function add() {\n  const { data } = await admin().from("a").select();\n  return { data };\n}\n`,
    "src/routes/+page.server.ts": `export const load = async () => {\n  const db = createClient(url, ${REF});\n  return { rows: await db.from("a").select() };\n};\n`,
    "server/utils/config.ts": `export function config() {\n  return { key: ${REF} };\n}\n`,
    "apps/api/src/hooks/auth.ts": `const db = createClient(url, ${REF});\n`,
    "astro.config.mjs": `export default { env: { schema: { SUPABASE_SERVICE_ROLE_KEY: envField.string({ context: "server", access: "secret" }) } } };\n`,
    "server/ssr.tsx": `export async function getServerSideProps(ctx) {\n  if (!ctx.user) return { props: { user: null } };\n  const serviceKey = ${REF};\n  const db = createClient(url, serviceKey);\n  return { props: { rows: await db.from("a").select() } };\n}\n`,
    "next.config.js": `if (!${REF}) throw new Error("missing");\n`,
  };
  for (const [file, text] of Object.entries(files)) {
    const found = rule(scanFiles({ [file]: text }), "DS-SUPA-001");
    assert.deepEqual(found.map((f) => f.severity), [], file);
  }
});

test("a new-style Supabase secret key is critical", () => {
  const key = "sb_" + "secret_" + "a1B2c3D4e5F6g7H8i9J0k1";
  const r = scanFiles({ "components/a.tsx": `const db = createClient(url, "${key}");\n` });
  assert.equal(rule(r, "DS-SECRET-SUPABASE")[0]?.severity, "critical");
  assert.ok(!JSON.stringify(r).includes(key));
});

test("env names that only look secret are not", () => {
  const sev = (text: string) => rule(scanFiles({ ".env": text }), "DS-ENV-001")[0]?.severity;
  assert.equal(sev("BYPASS_CACHE=yes\nREQUIRE_TOKEN=true\n"), "medium");
  assert.equal(sev("GMAIL_APP_PW=hunter22x\n"), "critical");
});

test("large unusual files stay fast", () => {
  const start = Date.now();
  scanFiles({ "lib/a.ts": "\n".repeat(200_000) + `const k = ${REF};\n` });
  assert.ok(Date.now() - start < 3000, `${Date.now() - start}ms`);
});
