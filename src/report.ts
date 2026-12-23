import type { ScanResult, Severity } from "./types.js";

const C = {
  reset: "\x1b[0m", bold: "\x1b[1m", dim: "\x1b[2m",
  red: "\x1b[31m", yellow: "\x1b[33m", blue: "\x1b[34m",
  green: "\x1b[32m", cyan: "\x1b[36m", gray: "\x1b[90m",
  bgRed: "\x1b[41m\x1b[97m",
};

const SEV_LABEL: Record<Severity, string> = {
  critical: "CRIT", high: "HIGH", medium: "MED ", low: "LOW ", info: "INFO",
};

function color(enabled: boolean) {
  return enabled ? C : (new Proxy({}, { get: () => "" }) as typeof C);
}

function sevColor(c: typeof C, s: Severity): string {
  switch (s) {
    case "critical": return c.red + c.bold;
    case "high": return c.red;
    case "medium": return c.yellow;
    case "low": return c.blue;
    default: return c.gray;
  }
}

const FUNNEL =
  "Want a human to verify these findings and catch the logic flaws a scanner can't?\n" +
  "Defendric runs a human-validated pentest on your app before you ship — https://defendric.com";

/** Pretty terminal report. */
export function renderTerminal(result: ScanResult, useColor = true): string {
  const c = color(useColor);
  const out: string[] = [];

  out.push("");
  out.push(`${c.bold}${c.cyan}  Defendric Preflight${c.reset} ${c.dim}· pre-launch security check${c.reset}`);
  out.push(`${c.dim}  ${result.filesScanned} files · stacks: ${result.stacks.join(", ") || "unknown"}${c.reset}`);
  out.push("");

  // Score banner
  const blocked = result.grade === "DO NOT SHIP";
  const scoreColor = blocked || result.score < 50 ? c.red : result.score < 90 ? c.yellow : c.green;
  out.push(`  ${c.bold}Launch readiness: ${scoreColor}${result.score}/100${c.reset}  ${blocked ? c.bgRed + " " + result.grade + " " + c.reset : scoreColor + result.grade + c.reset}`);

  const s = result.summary;
  out.push(
    `  ${c.red}${c.bold}${s.critical} critical${c.reset}  ${c.red}${s.high} high${c.reset}  ${c.yellow}${s.medium} medium${c.reset}  ${c.blue}${s.low} low${c.reset}  ${c.gray}${s.info} info${c.reset}`,
  );
  out.push("");

  if (result.findings.length === 0) {
    out.push(`  ${c.green}No issues found by the current checks.${c.reset}`);
    out.push(`  ${c.dim}That's good — but a scanner only sees known patterns. A human review still finds logic flaws.${c.reset}`);
    out.push("");
    out.push(c.dim + "  " + FUNNEL.replace(/\n/g, "\n  ") + c.reset);
    out.push("");
    return out.join("\n");
  }

  for (const f of result.findings) {
    if (f.severity === "info" && f.ruleId !== "DS-INTERNAL" && f.ruleId !== "DS-LIVE-UNREACHABLE") continue;
    const loc = f.file ? `${f.file}${f.line ? ":" + f.line : ""}` : "project-wide";
    out.push(`  ${sevColor(c, f.severity)}${SEV_LABEL[f.severity]}${c.reset}  ${c.bold}${f.title}${c.reset}  ${c.dim}[${f.ruleId}]${c.reset}`);
    out.push(`        ${c.gray}${loc}${f.confidence === "low" ? "  (low confidence)" : ""}${c.reset}`);
    if (f.snippet) out.push(`        ${c.dim}${f.snippet}${c.reset}`);
    out.push(`        ${f.description}`);
    out.push(`        ${c.green}Fix:${c.reset} ${f.remediation}`);
    out.push("");
  }

  out.push(`${c.dim}  ${"─".repeat(60)}${c.reset}`);
  out.push(c.cyan + "  " + FUNNEL.replace(/\n/g, "\n  ") + c.reset);
  out.push("");
  return out.join("\n");
}

/** Markdown report (for PR comments / files). */
export function renderMarkdown(result: ScanResult): string {
  const s = result.summary;
  const lines: string[] = [];
  lines.push(`# Defendric Preflight report`);
  lines.push("");
  lines.push(`**Launch readiness: ${result.score}/100 — ${result.grade}**`);
  lines.push("");
  lines.push(`\`${s.critical} critical\` · \`${s.high} high\` · \`${s.medium} medium\` · \`${s.low} low\``);
  lines.push("");
  lines.push(`Scanned ${result.filesScanned} files · stacks: ${result.stacks.join(", ") || "unknown"}`);
  lines.push("");
  if (result.findings.length === 0) {
    lines.push("No issues found by the current checks.");
  } else {
    for (const f of result.findings) {
      if (f.severity === "info" && f.ruleId !== "DS-INTERNAL" && f.ruleId !== "DS-LIVE-UNREACHABLE") continue;
      const loc = f.file ? `\`${f.file}${f.line ? ":" + f.line : ""}\`` : "_project-wide_";
      lines.push(`### ${f.severity.toUpperCase()} — ${f.title}`);
      lines.push(`${loc} · \`${f.ruleId}\`${f.owasp ? ` · ${f.owasp}` : ""}${f.confidence === "low" ? " · low confidence" : ""}`);
      lines.push("");
      if (f.snippet) {
        lines.push("```");
        lines.push(f.snippet);
        lines.push("```");
      }
      lines.push(f.description);
      lines.push("");
      lines.push(`**Fix:** ${f.remediation}`);
      lines.push("");
    }
  }
  lines.push("---");
  lines.push("");
  lines.push(FUNNEL);
  return lines.join("\n");
}
