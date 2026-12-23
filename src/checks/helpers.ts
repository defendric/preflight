import type { Finding, ScanContext, SourceFile } from "../types.js";

/** Iterate every regex match in a file, yielding the match and its 1-based line. */
export function* matches(
  ctx: ScanContext,
  file: SourceFile,
  re: RegExp,
): Generator<{ m: RegExpExecArray; line: number }> {
  const rx = new RegExp(re.source, re.flags.includes("g") ? re.flags : re.flags + "g");
  let m: RegExpExecArray | null;
  while ((m = rx.exec(file.text)) !== null) {
    yield { m, line: ctx.lineOf(file.text, m.index) };
    if (m.index === rx.lastIndex) rx.lastIndex++; // avoid zero-length loops
  }
}

/** Only source-code files (skip docs/lockfiles/config-noise for code checks). */
export function codeFiles(ctx: ScanContext): SourceFile[] {
  const codeExt = new Set(["js", "jsx", "ts", "tsx", "mjs", "cjs", "py", "vue", "svelte", "go", "rb", "php"]);
  return ctx.files.filter(
    (f) =>
      codeExt.has(f.ext) &&
      !f.rel.includes("/test/") &&
      !f.rel.includes("/tests/") &&
      !f.rel.includes("/__tests__/") &&
      !/\.(test|spec)\./.test(f.base),
  );
}

/** Redact a captured secret-looking value for safe display. */
export function redact(value: string): string {
  const v = value.trim().replace(/^['"]|['"]$/g, "");
  if (v.length <= 8) return "****";
  return v.slice(0, 4) + "****" + v.slice(-2);
}

/** A trimmed, single-line snippet of the matched region for the report. */
export function snippetAt(file: SourceFile, index: number, length = 120): string {
  const lineStart = file.text.lastIndexOf("\n", index) + 1;
  let lineEnd = file.text.indexOf("\n", index);
  if (lineEnd === -1) lineEnd = file.text.length;
  return file.text.slice(lineStart, lineEnd).trim().slice(0, length);
}

/**
 * Like snippetAt, but redacts `secret` on the FULL line BEFORE truncating, so a
 * secret longer than the snippet window can never survive into the output.
 * (Truncating first and then .replace()-ing can silently miss the match.)
 */
export function redactedSnippetAt(file: SourceFile, index: number, secret: string, length = 120): string {
  const lineStart = file.text.lastIndexOf("\n", index) + 1;
  let lineEnd = file.text.indexOf("\n", index);
  if (lineEnd === -1) lineEnd = file.text.length;
  let line = file.text.slice(lineStart, lineEnd);
  if (secret) line = line.split(secret).join(redact(secret));
  return line.trim().slice(0, length);
}

export function finding(f: Finding): Finding {
  return f;
}
