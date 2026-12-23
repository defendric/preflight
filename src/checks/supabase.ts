import type { Check, Finding } from "../types.js";
import { codeFiles, matches, snippetAt } from "./helpers.js";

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

    // 1) service_role key used in client-reachable code.
    const clientHints = /(components|app|pages|src\/(app|pages|components)|public|client)\//i;
    for (const f of codeFiles(ctx)) {
      const isServer = /(route|api|server|actions|lib\/server|\.server\.)/i.test(f.rel) && !clientHints.test(f.rel);
      for (const { m, line } of matches(ctx, f, /service_role|SERVICE_ROLE_KEY|SUPABASE_SERVICE/)) {
        // Skip matches that are inside a line comment (e.g. "// uses service_role").
        const lineText = snippetAt(f, m.index);
        if (/^\s*(\/\/|#|\*)/.test(lineText)) continue;
        // Flag hardest when it's in a clearly client file or a public env var.
        const inClient = clientHints.test(f.rel) || /NEXT_PUBLIC_|VITE_|REACT_APP_|EXPO_PUBLIC_/.test(
          f.text.slice(Math.max(0, m.index - 40), m.index + 40),
        );
        findings.push({
          ruleId: "DS-SUPA-001",
          title: "Supabase service-role key referenced in client-reachable code",
          severity: inClient ? "critical" : isServer ? "low" : "high",
          confidence: inClient ? "high" : "medium",
          owasp: "A01:2021",
          cwe: "CWE-200",
          file: f.rel,
          line,
          snippet: snippetAt(f, m.index),
          description:
            "The Supabase `service_role` key bypasses all Row Level Security. If it is used anywhere the browser can reach it, any visitor gains full read/write access to your entire database.",
          remediation:
            "Use the `service_role` key only in server-side code (API routes, server actions, Edge Functions) behind an env var without a public prefix. In the browser use the `anon`/publishable key, and rely on RLS for access control.",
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
