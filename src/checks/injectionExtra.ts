import type { Check, Finding } from "../types.js";
import { codeFiles, matches, snippetAt } from "./helpers.js";

/** DS-INJ: SSRF, path traversal, open redirect, NoSQL, template injection, framework HTML sinks. */
export const injectionExtraCheck: Check = {
  id: "DS-INJ",
  title: "SSRF, path traversal, open redirect & template injection",
  run(ctx): Finding[] {
    const findings: Finding[] = [];

    for (const f of codeFiles(ctx)) {
      const py = f.ext === "py";

      // SSRF: request library called with a concatenated/interpolated URL that includes req input.
      for (const { m, line } of matches(ctx, f, py
        ? /requests\.(?:get|post|put|delete|head)\s*\(\s*f?["'`][^"'`]*\{|requests\.(?:get|post)\s*\([^)]*\+/
        : /(?:fetch|axios(?:\.(?:get|post|put|delete))?)\s*\(\s*`[^`]*\$\{(?:req|request|ctx|params|query|body|input|url)/)) {
        findings.push(mk("DS-INJ-001", "Possible SSRF: server request to a user-controlled URL", "high", "A10:2021", "CWE-918", f.rel, line, snippetAt(f, m.index, 140),
          "The server makes an outbound request to a URL built from user input. An attacker can point it at internal services (cloud metadata, admin panels) that are not meant to be reachable.",
          "Validate the URL against an allow-list of hosts/schemes; block private and link-local address ranges."));
      }

      // Open redirect
      for (const { m, line } of matches(ctx, f, py
        ? /redirect\s*\(\s*request\.(args|GET|POST|values)\.get\(|redirect\s*\(\s*request\.[A-Za-z_]+\s*\)/
        : /res\.redirect\s*\(\s*(?!["'`/])(?:req|request)\b/)) {
        findings.push(mk("DS-INJ-002", "Open redirect from user input", "medium", "A01:2021", "CWE-601", f.rel, line, snippetAt(f, m.index),
          "Redirecting to a user-supplied URL lets attackers craft links on your domain that bounce victims to a phishing site.",
          "Redirect only to a fixed allow-list of paths, or validate that the target is a same-site relative path."));
      }

      // Path traversal: file read/open with concatenated request input.
      for (const { m, line } of matches(ctx, f, py
        ? /open\s*\(\s*[^)]*request\.[A-Za-z_]+|send_file\s*\(\s*[^)]*request\./
        : /(?:readFile|readFileSync|createReadStream|sendFile)\s*\(\s*[^)]*(?:req|request)\.(?:params|query|body)/)) {
        findings.push(mk("DS-INJ-003", "Possible path traversal in file access", "high", "A01:2021", "CWE-22", f.rel, line, snippetAt(f, m.index, 140),
          "A file path is built from user input, so `../../etc/passwd`-style input can read files outside the intended folder.",
          "Resolve the path and verify it stays within an allowed base directory; prefer looking up files by a fixed id, not a raw name."));
      }

      // NoSQL injection: req.body/query passed straight into a Mongo query, or $where.
      for (const { m, line } of matches(ctx, f, /\$where\s*:|\.find\s*\(\s*(?:req|request)\.(?:body|query|params)\s*\)|\.findOne\s*\(\s*(?:req|request)\.(?:body|query|params)\s*\)/)) {
        findings.push(mk("DS-INJ-004", "Possible NoSQL injection", "high", "A03:2021", "CWE-943", f.rel, line, snippetAt(f, m.index),
          "Passing raw request objects into a database query (or using `$where`) lets attackers inject operators like `{ $ne: null }` to bypass auth or dump data.",
          "Validate and cast each field explicitly; never pass `req.body`/`req.query` straight into a query. Avoid `$where`."));
      }

      // Server-side template injection (Python/Jinja, EJS/Handlebars with input).
      for (const { m, line } of matches(ctx, f, /render_template_string\s*\(\s*[^)]*(?:request|f["'`])|\.compile\s*\(\s*(?:req|request)\./)) {
        findings.push(mk("DS-INJ-005", "Server-side template injection", "high", "A03:2021", "CWE-1336", f.rel, line, snippetAt(f, m.index),
          "Rendering a template built from user input can lead to remote code execution through the template engine.",
          "Never build template source from input; pass user data only as template variables."));
      }

      // Framework HTML sinks
      for (const { m, line } of matches(ctx, f, /v-html\s*=|{@html\s/)) {
        findings.push(mk("DS-INJ-006", "Raw HTML rendering (`v-html` / `{@html}`)", "medium", "A03:2021", "CWE-79", f.rel, line, snippetAt(f, m.index),
          "Rendering raw HTML in Vue (`v-html`) or Svelte (`{@html}`) is an XSS risk when the content isn't strictly trusted.",
          "Render as text, or sanitize the HTML with a vetted sanitizer first."));
      }
    }

    return findings;
  },
};

function mk(
  ruleId: string, title: string, severity: Finding["severity"], owasp: string, cwe: string,
  file: string, line: number, snippet: string, description: string, remediation: string,
): Finding {
  return { ruleId, title, severity, confidence: "low", owasp, cwe, file, line, snippet, description, remediation };
}
