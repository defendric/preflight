import { resolve } from "node:path";
import { existsSync, statSync } from "node:fs";
import type { Finding, ScanResult, Severity } from "./types.js";
import { buildContext } from "./walk.js";
import { CHECKS } from "./checks/index.js";
import { scoreFindings } from "./score.js";

const SEV_ORDER: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

export function scan(targetPath: string): ScanResult {
  const root = resolve(targetPath);
  if (!existsSync(root) || !statSync(root).isDirectory()) {
    throw new Error(`Not a directory: ${root}`);
  }

  const ctx = buildContext(root);
  const findings: Finding[] = [];

  for (const check of CHECKS) {
    try {
      findings.push(...check.run(ctx));
    } catch (err) {
      // A broken check must never crash the whole scan.
      findings.push({
        ruleId: "DS-INTERNAL",
        title: `Check "${check.id}" failed to run`,
        severity: "info",
        confidence: "low",
        description: `The ${check.id} check threw an error and was skipped: ${(err as Error).message}`,
        remediation: "Please report this at https://github.com/defendric/defendric-scan/issues",
      });
    }
  }

  // Deduplicate identical (rule, file, line) findings.
  const seen = new Set<string>();
  const deduped = findings.filter((f) => {
    const key = `${f.ruleId}|${f.file ?? ""}|${f.line ?? ""}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });

  deduped.sort((a, b) => {
    const s = SEV_ORDER[a.severity] - SEV_ORDER[b.severity];
    if (s !== 0) return s;
    return (a.file ?? "").localeCompare(b.file ?? "");
  });

  const { score, grade } = scoreFindings(deduped);

  const summary: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of deduped) summary[f.severity]++;

  return {
    root,
    stacks: [...ctx.stacks].sort(),
    filesScanned: ctx.files.length,
    findings: deduped,
    score,
    grade,
    summary,
    generatedAt: new Date().toISOString(),
  };
}
