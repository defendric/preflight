import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { scan } from "../src/scanner.js";
import { renderMarkdown, renderTerminal } from "../src/report.js";
import { scrub } from "../src/scrub.js";

function scanFiles(files: Record<string, string>) {
  const dir = mkdtempSync(join(tmpdir(), "preflight-"));
  try {
    for (const [rel, text] of Object.entries(files)) {
      mkdirSync(dirname(join(dir, rel)), { recursive: true });
      writeFileSync(join(dir, rel), text);
    }
    return scan(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

// Fake values, assembled at runtime so no secret-shaped literal sits in the repo.
const S = "zq" + "FAKEvalue" + "81xk";
const LONG = (S + "Q7").repeat(12);
const pkg = '{"dependencies":{"express":"4.0.0"}}';

const CASES: Array<{ name: string; rule: string; file: string; text: string; secret: string }> = [
  { name: "Dockerfile ENV", rule: "DS-DOCKER-003", file: "Dockerfile", text: `FROM node:20\nENV API_SECRET=${S}\n`, secret: S },
  { name: "Dockerfile ENV, space form", rule: "DS-DOCKER-003", file: "Dockerfile", text: `FROM node:20\nENV API_SECRET ${S}\n`, secret: S },
  { name: "Dockerfile ENV, second pair", rule: "DS-DOCKER-003", file: "Dockerfile", text: `FROM node:20\nENV API_KEY=a DB_PASSWORD=${S}\n`, secret: S },
  { name: "Dockerfile curl with bearer token", rule: "DS-DOCKER-004", file: "Dockerfile", text: `FROM node:20\nRUN curl -H "Authorization: Bearer ${S}" https://x.test/i | sh\n`, secret: S },
  { name: "Flask config key", rule: "DS-PY-003", file: "app.py", text: `from flask import Flask\napp.config["SECRET_KEY"] = "${S}"\n`, secret: S },
  { name: "Django long key", rule: "DS-PY-001", file: "settings.py", text: `SECRET_KEY = "${LONG}"\n`, secret: LONG.slice(0, 20) },
  { name: "session secret", rule: "DS-COOKIE-004", file: "server.js", text: `app.use(session({ secret: "${S}" }));\n`, secret: S },
  { name: "jwt.verify literal", rule: "DS-JWT-001", file: "auth.js", text: `jwt.verify(token, "${S}", { algorithms: ["none"] });\n`, secret: S },
  { name: "env fallback literal", rule: "DS-JWT-001", file: "auth.js", text: `const o = { k: process.env.JWT_SECRET || "${S}", algorithms: ["none"] };\n`, secret: S },
  { name: "one-line private key", rule: "DS-SECRET-PRIVKEY", file: "sa.json", text: `{"private_key": "-----BEGIN ${"PRIVATE"} KEY-----\\n${LONG}\\n"}\n`, secret: LONG.slice(0, 20) },
  { name: "one-line private key, neutral name", rule: "DS-SECRET-PRIVKEY", file: "k.js", text: `const pem = "-----BEGIN ${"PRIVATE"} KEY-----\\n${LONG}";\n`, secret: LONG.slice(0, 20) },
  { name: "URL password beside another finding", rule: "DS-SINK-002", file: "x.js", text: `eval(run("amqp://bob:${S}@host/1"));\n`, secret: S },
  { name: "second secret beside a redacted one", rule: "DS-SECRET-AWS", file: "aws.js", text: `const a = "${"AK" + "IA"}ABCDEFGHIJKLMNOP", secretAccessKey = "${S}";\n`, secret: S },
];

for (const c of CASES) {
  test(`never prints the raw secret: ${c.name}`, () => {
    const r = scanFiles({ "package.json": pkg, [c.file]: c.text });
    assert.ok(r.findings.some((f) => f.ruleId === c.rule), `${c.rule} should still fire`);
    for (const out of [JSON.stringify(r), renderMarkdown(r), renderTerminal(r, false)]) {
      assert.ok(!out.includes(c.secret), `raw secret leaked: ${r.findings.map((f) => f.snippet).join(" | ")}`);
    }
  });
}

test("redaction keeps ordinary code readable", () => {
  const r = scanFiles({ "package.json": pkg, "a.js": "const token = Math.random().toString(36);\neval(userInput);\n" });
  const snippets = r.findings.map((f) => f.snippet);
  assert.ok(snippets.includes("eval(userInput);"));
  assert.ok(snippets.includes("const token = Math.random().toString(36);"));
});

test("a very long line stays fast", () => {
  const start = Date.now();
  scanFiles({ "package.json": pkg, "min.js": "eval(x);".repeat(300) + "a".repeat(400_000) + "\n" });
  assert.ok(Date.now() - start < 5000);
});

const HEX = "0f1e2d3c4b5a69788796a5b4c3d2e1f0";
const LEAKS: Array<[ext: string, line: string, secret?: string]> = [
  ["js", `const c = require("twilio")("AC${HEX}", "${HEX}");`, HEX],
  ["js", `new AWS.Credentials("x", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYzz");`, "wJalr"],
  ["js", `jwt.sign(user, "${S}", { algorithm: "none" });`],
  ["js", `crypto.createCipher("aes192", '${S}')`],
  ["js", `execSync("mysqldump -u root -p${S}")`],
  ["js", `fetch("http://x.test/v1?api_key=${S}")`],
  ["js", `fetch(\`http://x.test/\${id}?api_key=${S}\`)`],
  ["js", `fetch(\`http://x.test/\${id || "${S}"}\`)`],
  ["js", `x.replace(/"/g, "${S}").replace(/"/g, "b")`],
  ["js", `const q = "it's " + '${S}'; const r = "`],
  ["js", `eval(x); // old password ${S}`],
  ["js", `eval(x); /* ${S} */`],
  ["js", `console.log("password:", "${S}")`],
  ["ts", `const secret: string | undefined = "${S}";`],
  ["js", `f({ secret: ["${S}"], k: "abc" + "${S}" })`],
  ["js", `connect("amqp://bob:p@${S}@host/1")`],
  ["js", `const u = ok ? "${S}" : other;`],
  ["py", `run(x)  # token ${S}`],
  ["py", `s3 = boto3.client("s3", aws_secret_access_key="${S}")`],
  ["", `RUN curl -u user:${S} https://x.test/i | sh`],
  ["", `RUN curl -H "X-Api-Key: ${S}" https://x.test/i | sh`],
  ["", `RUN curl https://${S}@x.test/i | sh`],
  ["yml", `run: mysql --password ${S} -e x`],
  ["yml", `run: mysql --password=${S} -e x`],
  ["yml", `password: ${S}`],
  ["sql", `alter role app password '${S}';`],
  ["yml", `run: docker login -u me -p ${S}`],
  ["yml", `run: redis-cli -a ${S} ping`],
  ["sh", `DB_PW=${S} ./run`],
  ["yml", `db: { pw: ${S} }`],
  ["yml", `image: x # password ${S}`],
  ["tsx", `<Input value={v}/><Login pw="${S}"/>`],
  ["js", "fetch(`${base}${q ? `?api_key=" + S + '` : ""}`)'],
  ["js", `session({ secret: "$${S}" })`],
  ["py", `app.secret_key = "$${S}"`],
  ["js", `// login admin / ${S}, isAdmin = true`],
  ["js", ` * login admin / ${S}, isAdmin = true`],
  ["rb", `eval(x) # ${S}`],
  ["php", `eval($x); # ${S}`],
  ["vue", `<div v-html="x"></div> <!-- ${S} -->`],
  ["js", `return /"/.test(x) ? "${S}" : "b"`],
  ["js", `  mysqldump -u root -p${S} app`],
  ["js", `cache.get("${S}")`],
];
for (const [ext, line, secret = S] of LEAKS) {
  test(`scrub hides the value in: ${line.split(secret).join("<secret>")}`, () => {
    assert.ok(!scrub(line, ext).includes(secret), scrub(line, ext));
  });
}

test("scrub leaves the part that explains the finding", () => {
  const same: Array<[string, string]> = [
    ["js", 'jwt.verify(token, secret, { algorithms: ["none"] });'],
    ["js", 'console.log(jwt.decode(token));'],
    ["js", 'localStorage.setItem("token", token);'],
    ["js", 'const db = require("./lib/db");'],
    ["js", 'app.use(cors({ origin: "*", credentials: true }));'],
    ["js", 'db.query("SELECT * FROM users WHERE id = " + id);'],
    ["js", "db.query(`SELECT * FROM users WHERE id = '${id}'`);"],
    ["yml", '- "5432:5432"'],
    ["yml", 'run: echo "${{ secrets.API_KEY }}"'],
    ["sql", 'create policy "staff can read" on t using (true);'],
  ];
  for (const [ext, line] of same) assert.equal(scrub(line, ext), line);
  assert.equal(scrub('console.log("Token:", jwt.decode(token));', "js"), 'console.log("****", jwt.decode(token));');
  assert.equal(scrub("fetch(`https://api.x.test/u/${req.query.id}`)", "js"), "fetch(`https://api.x.test/****${req.query.id}`)");
});

const CONFIGS: Array<{ rule: string; file: string; text: string; shows: string }> = [
  { rule: "DS-CI-003", file: ".github/workflows/a.yml", text: "      - run: echo ${{ secrets.X }} && echo " + S + " | docker login --password-stdin\n", shows: "secrets." },
  { rule: "DS-CI-002", file: ".github/workflows/a.yml", text: `      - run: sshpass -p ${S} ssh h "\${{ github.event.issue.title }}"\n`, shows: "github.event.issue.title" },
  { rule: "DS-CI-004", file: ".github/workflows/a.yml", text: `      - { uses: a/b@v1, with: { x: ${S} } }\n`, shows: "a/b@v1" },
  { rule: "DS-DOCKER-006", file: "docker-compose.yml", text: `services: { db: { command: x ${S}, privileged: true } }\n`, shows: "privileged: true" },
  { rule: "DS-SECRET-AWS", file: "deploy.yml", text: `run: go ${S} id=${"AK" + "IA"}ABCDEFGHIJKLMNOP ${S}\n`, shows: "id=" },
];
for (const c of CONFIGS) {
  test(`config files are quoted from the match only: ${c.rule}`, () => {
    const snippet = scanFiles({ "package.json": pkg, [c.file]: c.text }).findings.find((f) => f.ruleId === c.rule)?.snippet ?? "";
    assert.ok(snippet.includes(c.shows), snippet);
    assert.ok(!snippet.includes(S), snippet);
  });
}

test("a line built to backtrack stays fast", () => {
  const start = Date.now();
  for (const ext of ["yml", "js"]) for (const s of ["key", "`${", "<a b={", "pw-"]) scrub(s.repeat(2000), ext);
  assert.ok(Date.now() - start < 500, `${Date.now() - start}ms`);
});
