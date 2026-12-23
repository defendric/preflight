import type { Check, Finding } from "../types.js";
import { matches, snippetAt } from "./helpers.js";

/** DS-CI: risky GitHub Actions / CI configuration. */
export const cicdCheck: Check = {
  id: "DS-CI",
  title: "CI/CD workflow security",
  run(ctx): Finding[] {
    const findings: Finding[] = [];
    const workflows = ctx.files.filter((f) => /\.github\/workflows\/.*\.ya?ml$/.test(f.rel));

    for (const f of workflows) {
      // pull_request_target with a checkout of the PR head = runs untrusted code with secrets.
      if (/pull_request_target/.test(f.text) && /actions\/checkout/.test(f.text) && /ref:\s*\$\{\{\s*github\.event\.pull_request\.head/.test(f.text)) {
        const idx = f.text.search(/pull_request_target/);
        findings.push(mk("DS-CI-001", "`pull_request_target` checks out untrusted PR code", "high", f.rel, ctx.lineOf(f.text, idx), snippetAt(f, idx),
          "`pull_request_target` runs with your repository secrets, and this workflow checks out the pull request's code. A malicious PR can then steal every secret in the job.",
          "Use `pull_request` for untrusted PRs, or never check out PR head code in a `pull_request_target` job that has secrets."));
      }
      // Untrusted interpolation into a run step (script injection).
      for (const { m, line } of matches(ctx, f, /run:\s*[\s\S]{0,200}?\$\{\{\s*github\.event\.(issue\.title|issue\.body|pull_request\.title|pull_request\.body|comment\.body|head_ref|head\.ref)/)) {
        findings.push(mk("DS-CI-002", "Untrusted input interpolated into a shell step", "high", f.rel, line, snippetAt(f, m.index, 120),
          "Attacker-controlled text (issue/PR title, comment, branch name) is inserted straight into a shell command. A crafted value runs arbitrary commands in your CI with your secrets.",
          "Pass the value through an `env:` variable and reference `\"$VAR\"` in the script, instead of interpolating `${{ ... }}` directly into `run:`."));
      }
      // Echoing a secret.
      for (const { m, line } of matches(ctx, f, /echo\s+[\s\S]{0,40}?\$\{\{\s*secrets\./)) {
        findings.push(mk("DS-CI-003", "Secret echoed in a workflow step", "medium", f.rel, line, snippetAt(f, m.index),
          "Printing a secret to the build log can expose it, especially in public repositories or shared logs.",
          "Never echo secrets; pass them as env vars to the tool that needs them."));
      }
      // Third-party action pinned to a moving tag.
      for (const { m, line } of matches(ctx, f, /uses:\s*(?!actions\/|github\/)[\w.-]+\/[\w.-]+@(?:v?\d+|main|master)\b/)) {
        findings.push(mk("DS-CI-004", "Third-party action pinned to a mutable tag", "low", f.rel, line, snippetAt(f, m.index),
          "A third-party action referenced by branch or major tag can be changed under you; a compromised action runs in your pipeline.",
          "Pin third-party actions to a full commit SHA."));
      }
    }

    return findings;
  },
};

function mk(
  ruleId: string, title: string, severity: Finding["severity"],
  file: string, line: number, snippet: string, description: string, remediation: string,
): Finding {
  return { ruleId, title, severity, confidence: "medium", owasp: "A05:2021", cwe: "CWE-94", file, line, snippet, description, remediation };
}
