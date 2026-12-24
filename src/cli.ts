#!/usr/bin/env node
import { writeFileSync } from "node:fs";
import { runScan } from "./scanner.js";
import { renderTerminal, renderMarkdown } from "./report.js";
import { VERSION } from "./version.js";

interface Args {
  path: string;
  url?: string;
  allowRemote: boolean;
  json: boolean;
  markdown: boolean;
  out?: string;
  noColor: boolean;
  failOn?: "critical" | "high" | "medium" | "low";
  help: boolean;
  version: boolean;
}

function parse(argv: string[]): Args {
  const a: Args = { path: ".", allowRemote: false, json: false, markdown: false, noColor: false, help: false, version: false };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    switch (arg) {
      case "-h": case "--help": a.help = true; break;
      case "-v": case "--version": a.version = true; break;
      case "--json": a.json = true; break;
      case "--markdown": case "--md": a.markdown = true; break;
      case "--no-color": a.noColor = true; break;
      case "--url": case "-u": a.url = argv[++i]; break;
      case "--allow-remote-target": a.allowRemote = true; break;
      case "--out": case "-o": a.out = argv[++i]; break;
      case "--fail-on": a.failOn = argv[++i] as Args["failOn"]; break;
      default:
        if (!arg.startsWith("-")) a.path = arg;
    }
  }
  return a;
}

const HELP = `
preflight ${VERSION} — catch security bugs before you ship.

USAGE
  preflight [path] [options]
  preflight mcp        Start the MCP server (same as preflight-mcp).
                       To scan a folder named "mcp", use ./mcp

ARGUMENTS
  path                 Project folder to scan (default: current directory)

OPTIONS
  --url, -u <url>      Also run safe live checks against a RUNNING app
                       (localhost/private only, unless --allow-remote-target)
  --allow-remote-target  Permit a non-local --url (only for hosts you own)
  --json               Output findings as JSON
  --markdown, --md     Output a Markdown report (good for PR comments)
  --out, -o <file>     Write the report to a file instead of stdout
  --fail-on <sev>      Exit non-zero if any finding >= this severity
                       (critical|high|medium|low) — use in CI
  --no-color           Disable ANSI colors
  --version, -v        Print version
  --help, -h           Show this help

EXAMPLES
  preflight                      # scan the current project
  preflight ./my-app --fail-on high
  preflight . --url http://localhost:3000   # source + live app
  preflight . --md -o report.md
  npx @defendric/preflight

Connect it to your AI with the MCP server:  preflight-mcp
Docs & human pentests:  https://defendric.com
`;

async function main(): Promise<void> {
  const argv = process.argv.slice(2);
  // MCP clients that launch the package by name reach this binary, not preflight-mcp.
  if (argv.length === 1 && argv[0] === "mcp") { await import("./mcp.js"); return; }

  const args = parse(argv);
  if (args.help) { process.stdout.write(HELP); return; }
  if (args.version) { process.stdout.write(VERSION + "\n"); return; }

  // Validate --fail-on up front: an unknown value must error, never silently pass CI.
  if (args.failOn !== undefined && !["critical", "high", "medium", "low"].includes(args.failOn)) {
    process.stderr.write(`preflight: invalid --fail-on value '${args.failOn}' (use one of: critical, high, medium, low)\n`);
    process.exit(2);
    return;
  }
  if (args.url !== undefined && args.url.length === 0) {
    process.stderr.write("preflight: --url needs a value, e.g. --url http://localhost:3000\n");
    process.exit(2);
    return;
  }

  let result;
  try {
    result = await runScan({ path: args.path, url: args.url, allowRemote: args.allowRemote });
  } catch (err) {
    process.stderr.write(`preflight: ${(err as Error).message}\n`);
    process.exit(2);
    return;
  }

  let output: string;
  if (args.json) output = JSON.stringify(result, null, 2);
  else if (args.markdown) output = renderMarkdown(result);
  else output = renderTerminal(result, !args.noColor && !!process.stdout.isTTY);

  if (args.out) {
    writeFileSync(args.out, output.replace(/\x1b\[[0-9;]*m/g, ""));
    process.stdout.write(`Report written to ${args.out}\n`);
  } else {
    process.stdout.write(output + "\n");
  }

  if (args.failOn) {
    const rank = { critical: 0, high: 1, medium: 2, low: 3 } as const;
    const threshold = rank[args.failOn];
    const hit = result.findings.some(
      (f) => f.severity in rank && rank[f.severity as keyof typeof rank] <= threshold,
    );
    if (hit) process.exit(1);
  }
}

main().catch((err) => {
  process.stderr.write(`preflight: ${err}\n`);
  process.exit(2);
});
