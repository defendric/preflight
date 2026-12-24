import type { Finding, ScanContext, SourceFile } from "../types.js";
import { CODE_EXT, MASK, redact, scrub } from "../scrub.js";

/** Prefixes that make a bundler or framework publish an env var to the browser. */
export const PUBLIC_PREFIX = /^(NEXT_PUBLIC_|NUXT_PUBLIC_|VITE_|REACT_APP_|EXPO_PUBLIC_|GATSBY_|PUBLIC_)/;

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

function lineAt(file: SourceFile, index: number): string {
  const lineStart = file.text.lastIndexOf("\n", index - 1) + 1;
  let lineEnd = file.text.indexOf("\n", index);
  if (lineEnd === -1) lineEnd = file.text.length;
  return file.text.slice(lineStart, lineEnd).trim();
}

/**
 * A trimmed, single-line, secret-free snippet of the matched region for the report.
 * For source code and SQL only. In YAML, shell and other config, values are not
 * quoted, so there is no telling them apart: build the snippet from the match instead.
 */
export function snippetAt(file: SourceFile, index: number, length = 120): string {
  return scrub(lineAt(file, index), file.ext).slice(0, length);
}

/**
 * Like snippetAt, but for a `secret` the caller has already identified: it is
 * replaced by a short hint. Redaction happens BEFORE truncating, so a secret
 * longer than the snippet window can never survive into the output.
 */
export function redactedSnippetAt(file: SourceFile, index: number, secret: string, length = 120): string {
  let line = lineAt(file, index);
  if (!CODE_EXT.has(file.ext)) {
    if (/PRIVATE KEY-----$/.test(secret)) return secret + MASK;
    // Config file: show only the name the secret is assigned to.
    const label = /(?:^|[\s{,"'])([A-Za-z_][\w.-]{0,40}["']?\s*[:=]\s*["']?)$/.exec(line.split(secret)[0])?.[1] ?? "";
    return scrub(label.replace(/["']/g, ""), "js") + (label.includes(":") ? " " : "") + redact(secret);
  }
  // A private-key match covers only the header; scrub() needs it to hide the body.
  if (secret && !/PRIVATE KEY-----$/.test(secret)) line = line.split(secret).join(redact(secret));
  return scrub(line, file.ext).slice(0, length);
}

export function finding(f: Finding): Finding {
  return f;
}

/** The role claim of a Supabase-style JWT, or undefined if this is not one. */
export function jwtRole(value: string): string | undefined {
  const payload = /eyJ[\w-]+\.(eyJ[\w-]+)/.exec(value)?.[1];
  if (!payload) return undefined;
  try {
    return (JSON.parse(Buffer.from(payload, "base64url").toString("utf8")) as { role?: string }).role;
  } catch {
    return undefined;
  }
}
