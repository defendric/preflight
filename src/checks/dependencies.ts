import type { Check, Finding } from "../types.js";
import { matches, snippetAt } from "./helpers.js";

/** DS-DEP: dependency / supply-chain hygiene (no network needed). */
export const dependenciesCheck: Check = {
  id: "DS-DEP",
  title: "Dependency & supply-chain hygiene",
  run(ctx): Finding[] {
    const findings: Finding[] = [];
    const pkg = ctx.files.find((f) => f.rel === "package.json");

    if (pkg) {
      const hasLock = ["package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb"].some((l) => ctx.allPaths.has(l));
      if (!hasLock) {
        findings.push({
          ruleId: "DS-DEP-001",
          title: "No lockfile committed",
          severity: "medium",
          confidence: "high",
          owasp: "A06:2021",
          cwe: "CWE-1104",
          file: "package.json",
          description: "There is no lockfile (package-lock.json / pnpm-lock.yaml / yarn.lock). Without one, installs can silently pull different, possibly malicious, dependency versions — and you can't reproduce a known-good build.",
          remediation: "Commit a lockfile and install with `npm ci` / `pnpm install --frozen-lockfile` in CI and production.",
        });
      }
      // Wildcard / latest version ranges.
      for (const { m, line } of matches(ctx, pkg, /"([^"]+)"\s*:\s*"(\*|latest|x)"/)) {
        findings.push({
          ruleId: "DS-DEP-002",
          title: `Dependency \`${m[1]}\` pinned to \`${m[2]}\``,
          severity: "medium",
          confidence: "high",
          owasp: "A06:2021",
          cwe: "CWE-1104",
          file: "package.json",
          line,
          snippet: snippetAt(pkg, m.index),
          description: `\`${m[1]}\` uses the floating version \`${m[2]}\`, so any install can pull a brand-new (and potentially compromised) release with no review.`,
          remediation: "Pin to a specific version or a caret range, and rely on the lockfile.",
        });
      }
    }

    // .npmrc / .yarnrc with an embedded auth token.
    for (const f of ctx.files) {
      if (!/\.npmrc$|\.yarnrc(\.yml)?$|\.pypirc$/.test(f.base)) continue;
      for (const { m, line } of matches(ctx, f, /_authToken\s*=\s*\S+|_auth\s*=\s*\S+|password\s*=\s*\S+|npmAuthToken:\s*\S+/)) {
        findings.push({
          ruleId: "DS-DEP-003",
          title: "Registry auth token committed in config",
          severity: "high",
          confidence: "high",
          owasp: "A07:2021",
          cwe: "CWE-798",
          file: f.rel,
          line,
          snippet: `${f.rel}: _authToken=****`,
          description: `\`${f.rel}\` contains a package-registry auth token. If committed, anyone can publish or install private packages as you.`,
          remediation: "Remove the token, rotate it, and inject it via an environment variable (e.g. `//registry/:_authToken=${NPM_TOKEN}`).",
        });
      }
    }

    // Python requirements without pins.
    const reqs = ctx.files.find((f) => f.rel === "requirements.txt");
    if (reqs) {
      const unpinned = reqs.text.split(/\r?\n/).filter((l) => l.trim() && !l.trim().startsWith("#") && !/[=<>~!]/.test(l)).length;
      if (unpinned > 0) {
        findings.push({
          ruleId: "DS-DEP-004",
          title: `${unpinned} unpinned Python dependenc${unpinned === 1 ? "y" : "ies"}`,
          severity: "low",
          confidence: "medium",
          owasp: "A06:2021",
          cwe: "CWE-1104",
          file: "requirements.txt",
          description: "Some requirements have no version specifier, so installs are not reproducible and can pull unexpected releases.",
          remediation: "Pin versions (`package==1.2.3`) or use a lock tool (pip-tools, uv, Poetry).",
        });
      }
    }

    return findings;
  },
};
