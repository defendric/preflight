import { resolve } from "node:path";
import { existsSync, statSync } from "node:fs";
import type { Finding, ScanResult, Severity } from "./types.js";
import { buildContext } from "./walk.js";
import { CHECKS } from "./checks/index.js";
import { scoreFindings } from "./score.js";
import { scanUrl } from "./dast.js";

const SEV_ORDER: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

export interface ScanOptions {
  path: string;
  /** Optional running app URL for live (DAST-lite) checks. */
  url?: string;
  /** Allow a non-local live target (requires ownership/permission). */
  allowRemote?: boolean;
}

function runStaticChecks(root: string): { findings: Finding[]; stacks: string[]; filesScanned: number } {
  const ctx = buildContext(root);
  const findings: Finding[] = [];
  for (const check of CHECKS) {
    try {
      findings.push(...check.run(ctx));
    } catch (err) {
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
  return { findings, stacks: [...ctx.stacks].sort(), filesScanned: ctx.files.length };
}

function finalize(root: string, stacks: string[], filesScanned: number, raw: Finding[]): ScanResult {
  const seen = new Set<string>();
  const findings = raw
    .filter((f) => {
      const key = `${f.ruleId}|${f.file ?? ""}|${f.line ?? ""}`;
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    })
    .sort((a, b) => {
      const s = SEV_ORDER[a.severity] - SEV_ORDER[b.severity];
      if (s !== 0) return s;
      return (a.file ?? "").localeCompare(b.file ?? "");
    });

  const { score, grade } = scoreFindings(findings);
  const summary: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) summary[f.severity]++;

  return {
    root,
    stacks,
    filesScanned,
    findings,
    score,
    grade,
    summary,
    generatedAt: new Date().toISOString(),
  };
}

/** Synchronous static scan of a project folder. */
export function scan(targetPath: string): ScanResult {
  const root = resolve(targetPath);
  if (!existsSync(root) || !statSync(root).isDirectory()) {
    throw new Error(`Not a directory: ${root}`);
  }
  const { findings, stacks, filesScanned } = runStaticChecks(root);
  return finalize(root, stacks, filesScanned, findings);
}

/** Static scan plus optional live (DAST-lite) checks against a running URL. */
export async function runScan(opts: ScanOptions): Promise<ScanResult & { liveReached?: boolean; liveTarget?: string }> {
  const root = resolve(opts.path);
  if (!existsSync(root) || !statSync(root).isDirectory()) {
    throw new Error(`Not a directory: ${root}`);
  }
  const { findings, stacks, filesScanned } = runStaticChecks(root);

  let liveReached: boolean | undefined;
  let liveTarget: string | undefined;
  if (opts.url) {
    const live = await scanUrl(opts.url, { allowRemote: opts.allowRemote });
    findings.push(...live.findings);
    liveReached = live.reached;
    liveTarget = live.target;
    if (!live.reached) {
      findings.push({
        ruleId: "DS-LIVE-UNREACHABLE",
        title: "Live target could not be reached",
        severity: "info",
        confidence: "high",
        file: live.target,
        description: `The running app at ${live.target} did not respond. The source scan still ran; start the app and re-run to include live checks.`,
        remediation: "Confirm the app is running and the URL/port is correct.",
      });
    }
  }

  const result = finalize(root, stacks, filesScanned, findings);
  return { ...result, liveReached, liveTarget };
}
