import type { Check, Finding } from "../types.js";
import { codeFiles, matches, snippetAt } from "./helpers.js";

/** DS-SINK: classic injection / RCE sinks fed by (likely) untrusted input. */
export const dangerousSinksCheck: Check = {
  id: "DS-SINK",
  title: "Dangerous code sinks (injection / RCE / XSS)",
  run(ctx): Finding[] {
    const findings: Finding[] = [];

    for (const f of codeFiles(ctx)) {
      const py = f.ext === "py";

      // Command execution
      for (const { m, line } of matches(ctx, f, py ? /subprocess\.(?:call|run|Popen)\([^)]*shell\s*=\s*True/ : /child_process\.(?:exec|execSync)\s*\(/)) {
        findings.push(mk("DS-SINK-001", "Command execution with a shell", "high", "A03:2021", "CWE-78", f.rel, line, snippetAt(f, m.index),
          "Running a shell command built from variables lets an attacker inject extra commands (`; rm -rf ...`).",
          py ? "Pass arguments as a list and avoid `shell=True`." : "Use `execFile`/`spawn` with an argument array, never a shell string built from input."));
      }

      // eval / Function
      for (const { m, line } of matches(ctx, f, py ? /\beval\s*\(|\bexec\s*\(/ : /\beval\s*\(|new\s+Function\s*\(/)) {
        findings.push(mk("DS-SINK-002", "Dynamic code evaluation (`eval`)", "high", "A03:2021", "CWE-95", f.rel, line, snippetAt(f, m.index),
          "Evaluating strings as code allows arbitrary code execution if any part of the string comes from input.",
          "Remove `eval`/`exec`. Parse data with JSON or a real parser instead."));
      }

      // React XSS
      for (const { m, line } of matches(ctx, f, /dangerouslySetInnerHTML/)) {
        findings.push(mk("DS-SINK-003", "React `dangerouslySetInnerHTML`", "medium", "A03:2021", "CWE-79", f.rel, line, snippetAt(f, m.index),
          "Injecting raw HTML into the page is a cross-site-scripting (XSS) risk if the content isn't strictly sanitized.",
          "Render text normally, or sanitize the HTML with a vetted library (e.g. DOMPurify) before inserting it."));
      }

      // innerHTML assignment from a variable
      for (const { m, line } of matches(ctx, f, /\.innerHTML\s*=\s*(?!["'`])/)) {
        findings.push(mk("DS-SINK-004", "Assignment to `innerHTML`", "low", "A03:2021", "CWE-79", f.rel, line, snippetAt(f, m.index),
          "Setting innerHTML from a variable can introduce XSS if the value is user-controlled.",
          "Use `textContent` for text, or sanitize before assigning HTML."));
      }

      // Python unsafe deserialization
      if (py) {
        for (const { m, line } of matches(ctx, f, /pickle\.loads?\s*\(|yaml\.load\s*\((?![^)]*Loader\s*=\s*yaml\.SafeLoader)/)) {
          findings.push(mk("DS-SINK-005", "Unsafe deserialization", "high", "A08:2021", "CWE-502", f.rel, line, snippetAt(f, m.index),
            "`pickle.loads` and `yaml.load` (without SafeLoader) can execute arbitrary code when fed crafted data.",
            "Use `yaml.safe_load`, and never unpickle data you did not produce yourself."));
        }
      }

      // SQL built by string concatenation / f-strings
      for (const { m, line } of matches(ctx, f, /(?:execute|query|raw)\s*\(\s*(?:f?["'`][^"'`]*(?:SELECT|INSERT|UPDATE|DELETE)[^"'`]*["'`]\s*(?:\+|%|\.format|\$\{|f["'`]))/i)) {
        findings.push(mk("DS-SINK-006", "SQL query built by string concatenation", "high", "A03:2021", "CWE-89", f.rel, line, snippetAt(f, m.index, 160),
          "Building SQL by concatenating or interpolating variables is the classic SQL-injection bug.",
          "Use parameterized queries / prepared statements (placeholders), never string building."));
      }
    }

    return findings;
  },
};

function mk(
  ruleId: string, title: string, severity: Finding["severity"], owasp: string, cwe: string,
  file: string, line: number, snippet: string, description: string, remediation: string,
): Finding {
  return { ruleId, title, severity, confidence: "medium", owasp, cwe, file, line, snippet, description, remediation };
}
