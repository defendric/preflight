<div align="center">

# 🛡️ Defendric Preflight

### Catch the security bugs in your app **before** you ship it.

Point it at your project. Get a launch-readiness score and a plain-English list of what to fix.
Run it yourself — or **connect it to the AI you already code with** and just say *"scan my app before I deploy."*

*by [**Divyaraj Dangar**](https://github.com/divyarajkdangar) · founder of [Defendric](https://defendric.com)*

[![npm](https://img.shields.io/npm/v/@defendric/preflight.svg)](https://www.npmjs.com/package/@defendric/preflight)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Node](https://img.shields.io/badge/node-%3E%3D18-green.svg)](https://nodejs.org)
![MCP](https://img.shields.io/badge/MCP-ready-7c3aed.svg)

<br>

<img src="https://raw.githubusercontent.com/defendric/preflight/main/demo.gif" alt="Defendric Preflight scanning an app and reporting a 0/100 launch-readiness score with critical findings" width="760">

</div>

---

## Why

AI writes most of the code in a lot of apps now. It's fast — and it ships the same security bugs over and over: a `.env` committed to GitHub, a Supabase `service_role` key dropped into the browser, an API route with no auth check, debug mode left on. Attackers run bots that find these within **minutes** of you going live.

**Defendric Preflight is the check you run right before you deploy.** It's built for people shipping real apps fast — not for security experts. Every finding tells you what's wrong, why it matters, and exactly how to fix it.

> The scan runs on your machine. Preflight sends no code, findings or telemetry anywhere. If you run it through an AI assistant, that assistant reads the results, with secret values hidden.

## Quick start

```bash
# scan the current folder — no install needed
npx @defendric/preflight

# or install it
npm install -g @defendric/preflight
preflight ./my-app
```

```
  Defendric Preflight · pre-launch security check
  11 files · stacks: nextjs, supabase, express

  Launch readiness: 0/100   DO NOT SHIP
  4 critical  8 high  4 medium  2 low

  CRIT  Supabase service-role key referenced in client-reachable code  [DS-SUPA-001]
        lib/supabase.ts:3
        The service_role key bypasses all Row Level Security. If the browser can
        reach it, any visitor gets full read/write to your entire database.
        Fix: use it only in server code; use the anon key in the browser.
  ...
```

## Connect it to your AI (the fun part)

Defendric Preflight ships as an **MCP server**, so your coding assistant can run it for you and explain the results in its own words. Works with Claude, Cursor, Windsurf, VS Code, Claude Code — anything that speaks [MCP](https://modelcontextprotocol.io).

**Claude Desktop / Claude Code** — add to your MCP config:

```json
{
  "mcpServers": {
    "preflight": {
      "command": "npx",
      "args": ["-y", "--package", "@defendric/preflight", "preflight-mcp"]
    }
  }
}
```

**Cursor / Windsurf** — add the same `preflight-mcp` command in Settings → MCP.

Then just ask:

> *"Run a Defendric security scan on this project and fix the critical issues before I deploy."*

Your AI calls the `scan_project` tool, reads the findings, and walks you through the fixes.

## What it checks

60+ checks across 20+ categories. A sample:

| Area | Examples |
|---|---|
| **Secrets & env** | `.env` not git-ignored, provider keys (AWS, Stripe, OpenAI, GitHub, Twilio, SendGrid…), DB connection strings with passwords, secrets in `NEXT_PUBLIC_` / `VITE_` / `REACT_APP_` vars |
| **Sensitive files** | private keys (`.pem`, `id_rsa`), SQL dumps, backups, `.htpasswd`, exposed `.git` in web roots |
| **Supabase** | `service_role` key reachable by the client, Row Level Security disabled, `using (true)` policies |
| **Access control** | data-changing API routes with no visible auth check, authorization flags hardcoded to `true` |
| **Auth / JWT / creds** | `none` algorithm, tokens decoded without verifying, default/weak passwords, missing rate limiting on login |
| **Injection / RCE / XSS** | `eval`, shell exec, unsafe deserialization, SQL concat, SSRF, path traversal, open redirect, NoSQL (`$where`), template injection, `dangerouslySetInnerHTML`, `v-html`, `{@html}` |
| **Config** | Django `DEBUG=True`, Flask `debug=True`, hardcoded `SECRET_KEY`, Next.js ignoring build errors, `verify=False`, missing security headers, no `helmet` |
| **Cookies** | missing `HttpOnly` / `Secure` / `SameSite`, hardcoded session secret |
| **Client-side** | tokens in `localStorage`, `postMessage` to `*`, `message` listener with no origin check, `target="_blank"` tabnabbing |
| **Crypto** | MD5/SHA-1 passwords, DES/RC4/ECB, `createCipher` (no IV), low bcrypt rounds, `Math.random()` for tokens |
| **Dependencies** | missing lockfile, `*`/`latest` versions, registry auth token committed, unpinned Python deps |
| **Docker / CI** | container running as root, `:latest` base, secrets in `ENV`/`ARG`, DB ports published, `pull_request_target` checking out untrusted code, secrets echoed in workflows |
| **Live app (optional)** | missing security headers, insecure cookie flags, version disclosure, permissive CORS, exposed `/.env` `/.git`, directory listing, stack-trace disclosure |

**Stacks:** JavaScript/TypeScript (Next.js, Express, React, Vue, Svelte) and Python (FastAPI, Django, Flask), plus `.env`, Docker, CI workflows and SQL/migrations.

### Also scan your running app (optional)

```bash
# source scan + safe live checks against your running app
preflight . --url http://localhost:3000
```

The live checks are **passive and localhost/private-only** by default — a launch sanity check, not a penetration test. It refuses non-local targets unless you pass `--allow-remote-target` for a host you own.

## Use it in CI

Fail a pull request if anything serious shows up:

```bash
npx @defendric/preflight . --fail-on high
```

```yaml
# .github/workflows/security.yml
- run: npx @defendric/preflight . --fail-on high
```

## Options

```
preflight [path] [options]

  --url, -u <url>     also run safe live checks against a running app
  --json              structured JSON output
  --markdown, --md    Markdown report (great for PR comments)
  --out, -o <file>    write to a file
  --fail-on <sev>     exit non-zero if any finding >= severity (for CI)
  --no-color          plain output
```

## A scanner is step one, not the whole answer

Automated scanning catches the **known patterns**. It can't reason about your app's business logic — the "can user A see user B's invoices?" bugs that only a human finds. If your app handles real users, money or sensitive data, get it reviewed before you scale.

> **[Defendric](https://defendric.com)** runs human-validated penetration tests that catch what scanners miss — with a fixed price and a report your customers' security teams will accept. If this tool flagged something scary, that's exactly what we do.

## Roadmap

- More rules + a dedicated rule pack (Opengrep)
- Dependency CVE scanning (OSV database)
- More stacks (Go, Ruby, PHP, Java)
- Optional local-LLM triage (Ollama) for offline fix suggestions
- VS Code extension

Contributions welcome — open an issue or PR.

## ⭐ Found something scary?

If Preflight caught a bug before it hit production, **star the repo** — it helps other developers find it before they ship too.

## Author

Built by **Divyaraj Dangar** — founder of [Defendric](https://defendric.com).
GitHub: [@divyarajkdangar](https://github.com/divyarajkdangar)

## License

MIT © Divyaraj Dangar / [Defendric](https://defendric.com)
