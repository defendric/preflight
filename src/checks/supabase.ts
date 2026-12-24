import type { Check, Finding, SourceFile } from "../types.js";
import { codeFiles, matches, PUBLIC_PREFIX, snippetAt } from "./helpers.js";

/**
 * DS-SUPA: the two mistakes that wreck vibe-coded Supabase apps —
 * the service_role key reaching the browser, and tables/policies with RLS
 * effectively disabled.
 */
export const supabaseCheck: Check = {
  id: "DS-SUPA",
  title: "Supabase: service-role key exposure & disabled RLS",
  run(ctx): Finding[] {
    if (!ctx.stacks.has("supabase")) return [];
    const findings: Finding[] = [];

    // 1) service_role key used where the browser can reach it. Using it in server code is normal.
    const hasFrontend = ctx.files.some(
      (f) =>
        /^(tsx|jsx|vue|svelte|html)$/.test(f.ext) ||
        (f.base === "package.json" && /"(next|react|vue|svelte|nuxt|astro|solid-js|preact|vite|@angular\/core)"\s*:/.test(f.text)),
    );
    for (const f of codeFiles(ctx)) {
      for (const { m, line } of matches(ctx, f, /service_role|SERVICE_ROLE_KEY|SUPABASE_SERVICE/)) {
        // Skip matches that are inside a line comment (e.g. "// uses service_role").
        const lineText = snippetAt(f, m.index);
        if (/^\s*(\/\/|#|\*)/.test(lineText)) continue;

        const exposure = serviceRoleExposure(f, m.index, ctx.stacks.has("nextjs"), hasFrontend);
        if (exposure === "server") continue;
        const shared = exposure === "unclear";
        findings.push({
          ruleId: "DS-SUPA-001",
          title: shared
            ? "Supabase service-role key used in a module not marked server-only"
            : "Supabase service-role key referenced in client-reachable code",
          severity: exposure === "client" ? "critical" : shared ? "low" : "high",
          confidence: exposure === "client" ? "high" : shared ? "low" : "medium",
          owasp: "A01:2021",
          cwe: "CWE-200",
          file: f.rel,
          line,
          snippet: lineText,
          description: shared
            ? "This module uses the Supabase `service_role` key, which bypasses all Row Level Security. That is fine on the server, but nothing here stops a browser component from importing it by mistake."
            : "The Supabase `service_role` key bypasses all Row Level Security. If it is used anywhere the browser can reach it, any visitor gains full read/write access to your entire database.",
          remediation: shared
            ? "Confirm only server code imports this file. In Next.js, add `import \"server-only\"` at the top so the build fails if a client component ever imports it."
            : "Use the `service_role` key only in server-side code (API routes, server actions, Edge Functions) behind an env var without a public prefix. In the browser use the `anon`/publishable key, and rely on RLS for access control.",
        });
      }
    }

    // 2) RLS disabled or wide-open policies in SQL/migrations.
    for (const f of ctx.files) {
      if (f.ext !== "sql") continue;
      for (const { m, line } of matches(ctx, f, /disable\s+row\s+level\s+security/i)) {
        findings.push({
          ruleId: "DS-SUPA-002",
          title: "Row Level Security explicitly disabled",
          severity: "critical",
          confidence: "high",
          owasp: "A01:2021",
          cwe: "CWE-284",
          file: f.rel,
          line,
          snippet: snippetAt(f, m.index),
          description:
            "A migration disables Row Level Security on a table. With RLS off and the anon key public, anyone can read and write that table directly through the Supabase API.",
          remediation:
            "Enable RLS (`alter table <t> enable row level security;`) and write explicit policies that scope rows to the authenticated user.",
        });
      }
      for (const { m, line } of matches(ctx, f, /create\s+policy[\s\S]{0,200}?using\s*\(\s*true\s*\)/i)) {
        findings.push({
          ruleId: "DS-SUPA-003",
          title: "Supabase policy allows all rows (`using (true)`)",
          severity: "high",
          confidence: "medium",
          owasp: "A01:2021",
          cwe: "CWE-284",
          file: f.rel,
          line,
          snippet: snippetAt(f, m.index, 160),
          description:
            "A policy uses `using (true)`, which matches every row for every caller — the same as having no access control at all.",
          remediation:
            "Scope the policy to the caller, e.g. `using (auth.uid() = user_id)`, so users can only see and change their own rows.",
        });
      }
    }

    return findings;
  },
};

/** Runs only on the server, by framework convention. */
const SERVER_FILE =
  /(^|\/)app\/(.*\/)?route\.[jt]sx?$|(^|\/)pages\/api\/|(^|\/)supabase\/functions\/|(^|\/)server\/|(^|\/)(middleware|proxy|instrumentation)\.[jt]s$|\.server\.|\+server\./;
/** Usually server code, but only by habit. */
const SERVER_FOLDER = /^api\/|(^|\/)(apps\/api|scripts|backend|functions|workers|cron|jobs)\//i;
const BROWSER_FOLDER = /(^|\/)(components|public|client|hooks)\//i;
/** Values written here are compiled into the browser bundle. */
const BUNDLED_CONFIG = /(^|\/)(next|vite|astro|webpack)\.config\.[cm]?[jt]s$|(^|\/)environments?\/environment[\w.]*\.ts$/;

/** A call whose arguments are sent to the visitor. */
const RESPONSE_CALL =
  /(?:\b(?:Response|NextResponse|res|response|reply|c|ctx)(?:\s*\.\s*status\([^()]*\))?\s*\.\s*(?:json|send|end)|\bnew\s+(?:Next)?Response|(?<![.\w])json)\s*$/;
/** Calls that hand their argument straight through. */
const TRANSPARENT_CALL = /(?:\benv\.get|\bgetenv|\bJSON\.stringify)\s*$/;
const JSX_TAG = /<[A-Za-z][\w.]*\s(?:[^<>]|=>){0,300}?$/;

/**
 * Does the value at `index` end up in the browser? Walks outwards through the
 * brackets around it, stopping at a function body or a call that consumes it.
 */
function sentToBrowser(text: string, index: number, jsx: boolean): "jsx" | "response" | undefined {
  const before = text.slice(Math.max(0, index - 500), index);
  const open: number[] = [];
  for (let i = 0; i < before.length; i++) {
    const c = before[i];
    if (c === '"' || c === "'") {
      const end = before.indexOf(c, i + 1);
      if (end !== -1 && !before.slice(i, end).includes("\n")) i = end;
    } else if (c === "(" || c === "{" || c === "[") open.push(i);
    else if (c === ")" || c === "}" || c === "]") open.pop();
  }

  for (const at of open.reverse()) {
    const head = before.slice(0, at);
    const inside = before.slice(at + 1);
    if (before[at] === "(") {
      if (RESPONSE_CALL.test(head)) return "response";
      if (/=>\s*$/.test(head)) return undefined;
      if (/[\w)\]>]\s*$/.test(head) && !TRANSPARENT_CALL.test(head) && !/\b(?:return|await)\s*$/.test(head)) return undefined;
    } else if (before[at] === "{") {
      if (/(?:=>|\)|\b(?:else|try|do|finally))\s*$/.test(head)) return undefined; // a function or block body
      if (/;/.test(inside) || /=>[^,]*$/.test(inside)) return undefined;
      if (/\bprops\s*:\s*$/.test(head)) return "response";
      if (jsx && JSX_TAG.test(head) && (/\w=$/.test(head) || /^\s*\.\.\./.test(inside))) return "jsx";
      if (jsx && /[^=]>\s*$/.test(head) && /^\s*[\w.]*$/.test(inside)) return "jsx";
    }
  }
  return undefined;
}

/**
 * Where a service_role reference runs:
 * - "client": certainly sent to the browser
 * - "likely": in a browser-facing folder or bundled config, or the key itself is hardcoded
 * - "server": server-only by framework convention or explicit marker
 * - "unclear": a shared module that either side could import
 */
function serviceRoleExposure(
  f: SourceFile, index: number, nextjs: boolean, hasFrontend: boolean,
): "client" | "likely" | "server" | "unclear" {
  const before = f.text.slice(Math.max(0, index - 500), index);
  const prefix = /\w*$/.exec(before)![0];
  if (PUBLIC_PREFIX.test(prefix)) return "client";
  if (/^[ \t]*["']use client["']/m.test(f.text.slice(0, 2000))) return "client";

  // The key itself, not a reference to an env var: `SERVICE_ROLE_KEY = "eyJ..."`.
  const literal = /^\w*["']?\s*(?::\s*\w+\s*)?[:=]\s*["'`]([\w.-]{20,})/.exec(f.text.slice(index, index + 200))?.[1];
  if (literal && !/your|example|placeholder|xxxx|changeme|^[A-Z_]+$/i.test(literal.replace(/^eyJ.*/, ""))) {
    return BROWSER_FOLDER.test(f.rel) ? "client" : "likely";
  }

  // `!KEY`, `Boolean(KEY)`, `KEY ? "set" : "missing"` and `KEY !== undefined` only test that the key is set.
  const after = f.text.slice(index, index + 100);
  const checkOnly =
    /(?:!|\bBoolean\(|\btypeof\s)\s*[\w.]*$/.test(before) || /^\w*["'`]?[)\]]?\s*(?:\?(?![.?])|[=!]==?|&&)/.test(after);
  if (BUNDLED_CONFIG.test(f.rel)) return checkOnly ? "server" : "likely";
  if (/(^|\/)nuxt\.config\./.test(f.rel)) return /\bpublic\s*:\s*\{[^}]*$/.test(before) ? "likely" : "server";

  if (!checkOnly && isReference(before)) {
    const jsx = /^[jt]sx$/.test(f.ext);
    if (sentToBrowser(f.text, index, jsx)) return "client";

    // The same, one step removed: `const k = KEY` or `const cfg = { k: KEY }`, then `k={k}` or `{...cfg}`.
    const declared = [...before.matchAll(/\b(?:const|let|var)\s+(\w+)\s*(?::[^=;]{1,60})?=(?![=>])/g)].pop();
    const value = declared && before.slice(declared.index + declared[0].length).replace(/\benv\.get\(/, "");
    if (declared && !/[();]/.test(value!)) {
      const property = /(\w+)\s*:\s*[\w.]*$/.exec(value!)?.[1];
      const uses = new RegExp(String.raw`(?<![!\w]|[^.]\.)${declared[1]}\b(?:\.(\w+))?(?!\s*(?::|\?(?![.?])|[=!]=|&&))`, "g");
      let sent: "jsx" | "response" | undefined;
      for (const use of [...f.text.matchAll(uses)].slice(0, 200)) {
        if (use[1] !== undefined && use[1] !== property) continue; // `cfg.url`, not the key
        if (!isReference(f.text.slice(Math.max(0, use.index - 500), use.index))) continue;
        const how = sentToBrowser(f.text, use.index, jsx);
        if (how === "jsx") return "client";
        sent ??= how;
      }
      if (sent) return "likely";
    }
  }

  if (/^[ \t]*["']use server["']|^[ \t]*import\s+["']server-only["']/m.test(f.text) || SERVER_FILE.test(f.rel)) return "server";
  if (BROWSER_FOLDER.test(f.rel)) return "likely";
  if (f.ext === "py" || !hasFrontend || SERVER_FOLDER.test(f.rel)) return "server";
  if (nextjs && /(^|\/)app\/(.*\/)?(page|layout|template)\.[jt]sx?$/.test(f.rel)) return "server";
  return "unclear";
}

/** False when the name only appears inside a message or a role comparison, e.g. `"SERVICE_ROLE_KEY is not set"`. */
function isReference(before: string): boolean {
  const text = before.slice(before.lastIndexOf("\n") + 1).replace(/\w*$/, "").replace(/`[^`]*\$\{(?=[^}`]*$)/, "");
  if (/env(?:iron)?\s*(?:\.get\(|\[)\s*["'`]$/.test(text)) return true;
  return (text.replace(/"[^"]*"|'[^']*'|`[^`]*`/g, "").match(/["'`]/g) ?? []).length === 0;
}
