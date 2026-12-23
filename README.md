<div align="center">

# 🛡️ Defendric Scan

### Catch the security bugs in your app **before** you ship it.

Point it at your project. Get a launch-readiness score and a plain-English list of what to fix.
Run it yourself — or **connect it to the AI you already code with** and just say *"scan my app before I deploy."*

[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Node](https://img.shields.io/badge/node-%3E%3D18-green.svg)](https://nodejs.org)
![MCP](https://img.shields.io/badge/MCP-ready-7c3aed.svg)

</div>

---

## Why

AI writes most of the code in a lot of apps now. It's fast — and it ships the same security bugs over and over: a `.env` committed to GitHub, a Supabase `service_role` key dropped into the browser, an API route with no auth check, debug mode left on. Attackers run bots that find these within **minutes** of you going live.

**Defendric Scan is the check you run right before you deploy.** It's built for people shipping real apps fast — not for security experts. Every finding tells you what's wrong, why it matters, and exactly how to fix it.

> Nothing leaves your machine. The scan runs locally; no code, findings or telemetry are sent anywhere.

## Quick start

```bash
# scan the current folder — no install needed
npx defendric-scan

# or install it
npm install -g defendric-scan
defendric-scan ./my-app
```

```
  Defendric Scan · pre-launch security check
  11 files · stacks: nextjs, supabase, express

  Launch readiness: 0/100   DO NOT SHIP
  4 critical  9 high  3 medium  2 low

  CRIT  Supabase service-role key referenced in client-reachable code  [DS-SUPA-001]
        lib/supabase.ts:3
        The service_role key bypasses all Row Level Security. If the browser can
        reach it, any visitor gets full read/write to your entire database.
        Fix: use it only in server code; use the anon key in the browser.
  ...
```

## Connect it to your AI (the fun part)

Defendric Scan ships as an **MCP server**, so your coding assistant can run it for you and explain the results in its own words. Works with Claude, Cursor, Windsurf, VS Code, Claude Code — anything that speaks [MCP](https://modelcontextprotocol.io).

**Claude Desktop / Claude Code** — add to your MCP config:

```json
{
  "mcpServers": {
    "defendric-scan": {
      "command": "npx",
      "args": ["-y", "defendric-scan-mcp"]
    }
  }
}
```

**Cursor / Windsurf** — add the same `defendric-scan-mcp` command in Settings → MCP.

Then just ask:

> *"Run a Defendric security scan on this project and fix the critical issues before I deploy."*

Your AI calls the `scan_project` tool, reads the findings, and walks you through the fixes.

## What it checks (v0.1)

| Area | Examples |
|---|---|
| **Secrets & env** | `.env` not git-ignored, API keys / private keys hardcoded in source, secrets in `NEXT_PUBLIC_` / `VITE_` / `REACT_APP_` vars (shipped to the browser) |
| **Supabase** | `service_role` key reachable by the client, Row Level Security disabled, `using (true)` policies |
| **Access control** | Data-changing API routes with no visible auth check (Next.js / Express) |
| **Auth / JWT** | `none` algorithm, tokens decoded without verifying the signature |
| **Injection / RCE / XSS** | `eval`, shell command execution, unsafe deserialization, SQL built by string concat, `dangerouslySetInnerHTML` |
| **Config** | Django `DEBUG=True`, Flask `debug=True`, Next.js ignoring build errors, missing security headers, no `helmet` |
| **Crypto** | passwords hashed with MD5/SHA-1, `Math.random()` used for tokens/secrets |
| **CORS** | wildcard origin combined with credentials |

**Stacks:** JavaScript/TypeScript (Next.js, Express, React) and Python (FastAPI, Django, Flask), plus `.env`, Docker and SQL/migrations. More coming.

## Use it in CI

Fail a pull request if anything serious shows up:

```bash
npx defendric-scan . --fail-on high
```

```yaml
# .github/workflows/security.yml
- run: npx defendric-scan . --fail-on high
```

## Options

```
defendric-scan [path] [options]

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
- Dependency CVE scanning (OSV) and optional DAST against a local URL
- More stacks (Go, Ruby, PHP, Java)
- Optional local-LLM triage (Ollama) for offline fix suggestions
- VS Code extension

Contributions welcome — open an issue or PR.

## License

Apache-2.0. Built and maintained by [Defendric](https://defendric.com).
