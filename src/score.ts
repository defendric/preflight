import type { Finding, Severity } from "./types.js";

/** Points deducted per finding, weighted by severity. */
const COST: Record<Severity, number> = {
  critical: 30,
  high: 15,
  medium: 6,
  low: 2,
  info: 0,
};

/**
 * Launch-readiness score from 0–100. A single critical can tank the score,
 * which is intentional: one exposed service-role key is a launch blocker.
 */
export function scoreFindings(findings: Finding[]): { score: number; grade: string } {
  let deduction = 0;
  for (const f of findings) {
    // Lower-confidence findings deduct less.
    const factor = f.confidence === "low" ? 0.4 : f.confidence === "medium" ? 0.7 : 1;
    deduction += COST[f.severity] * factor;
  }
  const score = Math.max(0, Math.round(100 - deduction));
  return { score, grade: gradeFor(score, findings) };
}

function gradeFor(score: number, findings: Finding[]): string {
  const hasCritical = findings.some((f) => f.severity === "critical");
  if (hasCritical) return "DO NOT SHIP";
  if (score >= 90) return "Ready to ship";
  if (score >= 75) return "Ship with fixes";
  if (score >= 50) return "Needs work";
  return "Not launch-ready";
}
