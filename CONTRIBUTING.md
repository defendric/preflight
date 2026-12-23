# Contributing to Preflight

Thanks for helping make shipping safer! Preflight is a local-only pre-launch security scanner — contributions that add high-signal checks or reduce false positives are especially welcome.

## Dev setup

```bash
git clone https://github.com/defendric/preflight
cd preflight
npm install
npm run build
npm test            # runs the smoke tests
node dist/cli.js fixtures/vulnerable-app   # should score 0
node dist/cli.js fixtures/safe-app          # should score 100
```

## Adding a check

1. Create `src/checks/<name>.ts` exporting a `Check` (see the existing ones).
2. Every finding needs: a stable `ruleId` (`DS-<AREA>-NNN`), a severity, a `confidence`, a plain-English `description`, and a concrete `remediation`.
3. Add a **vulnerable + a safe** example under `fixtures/` and confirm the vulnerable one fires while the clean one stays silent.
4. Register your check in `src/checks/index.ts`.

## Principles

- **Local-only.** The core must never send code, findings, or telemetry anywhere. Any network feature must be explicit and opt-in. The live (`--url`) scanner only ever hits localhost/private targets.
- **Prefer a missed finding over a noisy false positive.** Use `confidence: "low"` when unsure; the score weights those down.
- **Never print a raw secret.** Redact captured values.
- Plain-English fixes. The audience is developers shipping fast, not security experts.

## Reporting issues

Open a GitHub issue with the stack (Next.js, FastAPI, …), a minimal repro, and what you expected. Security issues in the tool itself: please disclose privately (see SECURITY, or email the address on defendric.com) rather than opening a public issue.
