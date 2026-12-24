# CLAUDE.md — preflight

Pre-launch security scanner for vibe-coded apps. CLI + MCP server. TypeScript, zero-runtime-dependency core (only the MCP SDK). Local-only: it must never send code, findings or telemetry anywhere.

## Commands
- `npm run build` — compile to `dist/` (tsc).
- `npm run dev -- <path>` — run the CLI from source (tsx).
- `node dist/cli.js fixtures/vulnerable-app` — scan the vulnerable fixture (should score 0).
- `node dist/cli.js fixtures/safe-app` — scan the clean fixture (should score 100, zero findings).
- `node dist/cli.js fixtures/safe-supabase-app` — a correct Next.js + Supabase app (should also score 100).
- `npm test` — run the tests.

## Architecture
- `src/walk.ts` — walks the project, loads text files, detects stacks, builds `ScanContext`.
- `src/checks/*.ts` — one file per check area; each exports a `Check` with a `run(ctx)` returning `Finding[]`.
- `src/checks/index.ts` — the `CHECKS` registry (order = report order).
- `src/scanner.ts` — runs all checks, dedupes, sorts, scores.
- `src/score.ts` — 0–100 launch-readiness score (severity × confidence).
- `src/scrub.ts` — makes any quoted line of user code safe to print.
- `src/report.ts` — terminal / markdown renderers (+ the closing "get a human review" note).
- `src/cli.ts` — argument parsing, output, `--fail-on` exit codes.
- `src/mcp.ts` — MCP stdio server exposing the `scan_project` tool to any AI client.

## Adding a check
1. Create `src/checks/<name>.ts` exporting a `Check`.
2. Give every finding: a stable `ruleId` (`DS-<AREA>-NNN`), severity, confidence, plain-English `description`, concrete `remediation`.
3. Add a vulnerable + safe example to `fixtures/` and confirm vulnerable fires / safe stays clean.
4. Register it in `src/checks/index.ts`.

## Rules
- **Local-only.** No network calls in the core. If a feature ever needs one (rule updates, OSV db), it must be explicit and opt-in.
- **No false-positive spam.** Prefer `confidence: "low"` over a confident wrong call; the score weights low-confidence findings down.
- **Never print raw secrets.** Quote user code only through `snippetAt()` / `redactedSnippetAt()`, which pass it through `scrub()` (`src/scrub.ts`): quoted values are hidden unless known to be harmless. Add new rules' risky lines to `test/redaction.test.ts`.
- Keep the closing line recommending a human security review (→ defendric.com) in reports.
