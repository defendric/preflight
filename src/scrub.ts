/**
 * Everything the report quotes from a user's project passes through scrub().
 *
 * It works by default-deny: a quoted value is hidden unless it is recognisably
 * harmless (an algorithm name, `*`, an import path, an object key...). Guessing
 * which literals are secret always misses some; guessing which are safe fails
 * towards showing too little.
 */

export const MASK = "****";

/** Minified bundles can hold megabyte-long lines; snippets only ever show the start. */
const MAX_LINE = 2000;

/** Values with a recognisable secret shape, whatever they are assigned to. */
const TOKEN_SHAPES =
  /\b(?:AC[0-9a-f]{32}|(?:AKIA|ASIA)[0-9A-Z]{16}|[sr]k_(?:live|test)_[0-9A-Za-z]{8,}|sk-[\w-]{20,}|gh[pousr]_\w{36,}|github_pat_\w{20,}|glpat-[\w-]{20,}|AIza[\w-]{35}|xox[baprs]-[\w-]{10,}|eyJ[\w-]{10,}(?:\.[\w-]*){0,2}|SG\.[\w-]{16,}\.[\w-]{16,}|npm_\w{36}|pypi-[\w-]{16,}|whsec_\w{16,}|sb_secret_[\w-]{10,})/g;

const SAFE_WORD =
  /^(?:|\*|none|[hrpe]s(?:256|384|512)|md[245]|sha-?(?:1|224|256|384|512)|(?:des|3des|des3|des-ede3?|rc2|rc4|bf|blowfish|aes-?(?:128|192|256))(?:-(?:ecb|cbc|cfb|ofb|gcm|ctr))?|utf-?8|hex|base64(?:url)?|ascii|latin1|_blank|_self|noopener|noreferrer|noopener noreferrer|lax|strict|message|use client|use server|true|false|latest|x|0\.0\.0\.0|127\.0\.0\.1|localhost)$/i;

const NAME = /^[A-Za-z_][\w.:-]{0,39}$/;
export const CODE_EXT = new Set(["js", "jsx", "ts", "tsx", "mjs", "cjs", "vue", "svelte", "go", "rb", "php", "java", "py"]);

export function hasSecretShape(value: string): boolean {
  return value.search(TOKEN_SHAPES) !== -1;
}

/** Redact a captured secret-looking value, leaving a short hint of which key it is. */
export function redact(value: string): string {
  const v = value.trim().replace(/^['"]|['"]$/g, "");
  if (v.length < 16) return MASK; // too short to show a hint without giving most of it away
  return v.slice(0, 4) + MASK + v.slice(-2);
}

/** Keep the scheme and host; userinfo, path and query can all carry credentials. */
function scrubUrl(url: string): string {
  const m = /^([a-z][\w+.-]*:\/\/)([^\s/?#]*)(.*)$/i.exec(url);
  if (!m) return MASK;
  if (url.includes("@")) return m[1] + MASK;
  if (!/^[\w.-]*(?::\d+)?$/.test(m[2])) return m[1] + MASK;
  return m[1] + m[2] + (m[3].length > 1 ? "/" + MASK : m[3]);
}

/** Text of a string literal (or one static chunk of a template), made safe to show. */
function scrubLiteral(text: string, code = true): string {
  if (SAFE_WORD.test(text)) return text;
  if (/^[\w-]{4}\*{4}[\w-]{2}$/.test(text)) return text; // a hint redact() already produced
  // A variable reference. In code, "$x" is just a string that starts with a dollar.
  if (!code && /^\$\{\{[^}]*\}\}$|^\$\{\w+\}$|^\$[A-Z_][A-Z0-9_]*$/.test(text)) return text;
  if (/^(?:\d{1,3}(?:\.\d{1,3}){3}:)?\d{2,5}:\d{2,5}$/.test(text)) return text; // a port mapping
  if (/^[\s/?&=:.,;'"()%<>-]*$/.test(text)) return text; // punctuation between interpolations
  if (/^[a-z][\w+.-]*:\/\//i.test(text)) return scrubUrl(text);
  const sql = /^\s*(?:select|insert|update|delete)\b[^'"`=]*/i.exec(text);
  if (sql && !/\d{4,}/.test(sql[0])) {
    const rest = text.slice(sql[0].length);
    return sql[0] + (/^[\s='"(%]*$/.test(rest) ? rest : MASK);
  }
  return MASK;
}

/** Is this literal a name (import path, object key, storage key) rather than a value? */
function isName(before: string, text: string, after: string): boolean {
  if (/(?:\brequire\s*\(|\bfrom|\bimport\s*\(?)\s*$/.test(before)) return text.length <= 80 && !hasSecretShape(text);
  if (!NAME.test(text) || hasSecretShape(text) || (text.length >= 20 && /\d/.test(text))) return false;
  if (/\d/.test(text) && /[a-z]/.test(text) && /[A-Z]/.test(text)) return false; // reads like a password
  if (/^\s*:/.test(after) && /(?:^|[{,])\s*$/.test(before)) return true;
  if (/^\s*\]/.test(after) && /[\w)\]]\s*\[\s*$/.test(before)) return true;
  return /(?:\.(?:setItem|getItem|removeItem|get|set|header|setHeader|cookie)|\bgetenv)\s*\(\s*$/.test(before);
}

/** Text outside any string literal: shapes, credentials in URLs, flags and assignments. */
function scrubBare(text: string, code: boolean): string {
  let out = text
    .replace(/\b[a-z][\w+.-]{1,20}:\/\/[^\s"'`<>)]+/gi, scrubUrl)
    .replace(/\b(Bearer|Basic)\s+[^\s"'`]+/gi, `$1 ${MASK}`)
    .replace(TOKEN_SHAPES, MASK)
    // Command-line flags; also in code, where the line may sit inside a multi-line string.
    .replace(/(\s-p)(?!ort)[^\s"'`-][^\s"'`]*/g, `$1${MASK}`)
    .replace(/(\s--(?=[\w-]*(?:pass|pw|secret|token|key|auth|cred))[\w-]+[= ]\s*)(?!\$)[^\s"'`]+/gi, `$1${MASK}`);
  if (!code) {
    out = out
      .replace(/(\s(?:-u|--user|-[pa])[= ]\s*)(?!\$)[^\s"'`]+/g, `$1${MASK}`)
      .replace(/((?<![\w.-])(?=[\w.-]*(?:pass|pw|secret|token|key|cred|auth))[\w.-]+\s*[:=]\s*)(?![\s$"'`*])[^\s"'`]+/gi, `$1${MASK}`);
  }
  return out.replace(/[\w+/=-]{24,}/g, (v) => (/\d/.test(v) && /[a-z]/i.test(v) ? MASK : v));
}

/** Index just past a regex literal starting at `i`, or -1 when `/` is not one. */
function regexEnd(line: string, i: number): number {
  // Not after `}`: in JSX, `value={v}/>` closes a tag.
  if (!/(?:^|[(,=:[!&|?{;]|\breturn)\s*$/.test(line.slice(Math.max(0, i - 20), i))) return -1;
  let inClass = false;
  for (let j = i + 1; j < line.length; j++) {
    const c = line[j];
    if (c === "\\") j++;
    else if (c === "[") inClass = true;
    else if (c === "]") inClass = false;
    else if (c === "/" && !inClass) return j + 1;
  }
  return -1;
}

/** Index of the quote closing the string that opens at `i`, or the text length. Follows nested templates. */
function stringEnd(s: string, i: number): number {
  const quote = s[i];
  let j = i + 1;
  while (j < s.length && s[j] !== quote) {
    if (s[j] === "\\") j += 2;
    else if (quote === "`" && s[j] === "$" && s[j + 1] === "{") j = expressionEnd(s, j + 2) + 1;
    else j++;
  }
  return Math.min(j, s.length);
}

/** Index of the `}` closing a `${` whose expression starts at `i`, or the text length. */
function expressionEnd(s: string, i: number): number {
  let depth = 1;
  for (let j = i; j < s.length; j++) {
    const c = s[j];
    if (c === '"' || c === "'" || c === "`") j = stringEnd(s, j);
    else if (c === "{") depth++;
    else if (c === "}" && --depth === 0) return j;
  }
  return s.length;
}

/** Scrub the inside of a template literal, keeping `${expressions}` readable. */
function scrubTemplate(body: string, ext: string): string {
  let out = "";
  let i = 0;
  while (i < body.length) {
    const open = body.indexOf("${", i);
    out += scrubLiteral(body.slice(i, open === -1 ? body.length : open));
    if (open === -1) break;
    const end = expressionEnd(body, open + 2);
    if (end >= body.length) return out + "${" + MASK;
    out += "${" + scrubLine(body.slice(open + 2, end), ext) + "}";
    i = end + 1;
  }
  return out;
}

const HASH_COMMENTS = new Set(["py", "rb", "php"]);

/** The comment marker starting at `i`, or "" when there is none. */
function commentAt(line: string, i: number, ext: string, code: boolean): string {
  const c = line[i];
  if (c === "#") return HASH_COMMENTS.has(ext) || (!code && (i === 0 || /\s/.test(line[i - 1]))) ? "#" : "";
  if (c === "<") return line.startsWith("<!--", i) ? "<!--" : "";
  if (ext === "sql") return line.startsWith("--", i) ? "--" : "";
  if (!code || ext === "py" || ext === "rb" || line[i - 1] === ":") return "";
  if (c === "*" && i === 0) return "*"; // inside a block comment
  return c === "/" && (line[i + 1] === "/" || line[i + 1] === "*") ? c + line[i + 1] : "";
}

function scrubLine(line: string, ext: string): string {
  const code = CODE_EXT.has(ext);
  let out = "";
  let bare = "";
  const flush = () => { out += scrubBare(bare, code); bare = ""; };

  for (let i = 0; i < line.length; i++) {
    const c = line[i];

    // Comments add nothing to the finding and may say anything.
    const comment = commentAt(line, i, ext, code);
    if (comment) {
      const end = comment === "/*" ? line.indexOf("*/", i + 2) : -1;
      if (end !== -1 && line.slice(end + 2).trim()) { i = end + 1; continue; }
      flush();
      return out.trim() ? out.trimEnd() : `${comment} ${MASK}`;
    }

    if (code && ext !== "py" && c === "/") {
      const end = regexEnd(line, i);
      if (end > 0) { flush(); out += line.slice(i, end).length > 40 ? `/${MASK}/` : scrubBare(line.slice(i, end), false); i = end - 1; continue; }
    }

    if (c !== '"' && c !== "'" && c !== "`") { bare += c; continue; }

    const j = stringEnd(line, i);
    const closed = j < line.length;
    const text = line.slice(i + 1, j);

    if (c === "`") {
      flush();
      out += "`" + scrubTemplate(text, ext) + (closed ? "`" : "");
    } else if (!closed) {
      // Quotes do not pair up, so nothing after the first one can be trusted.
      const first = line.search(/["'`]/);
      return scrubBare(line.slice(0, first), false) + line[first] + MASK;
    } else {
      const before = line.slice(Math.max(0, i - 40), i);
      flush();
      const keep = (ext === "sql" && c === '"' && text.length <= 63) || isName(before, text, line.slice(j + 1, j + 20));
      out += c + (keep ? scrubBare(text, true) : scrubLiteral(text, code)) + c;
    }
    i = j;
  }
  flush();
  return out;
}

/** Make one line of a user's file safe to print. */
export function scrub(line: string, ext = ""): string {
  const s = line.trim().slice(0, MAX_LINE);
  const key = /-----BEGIN [A-Z ]{0,30}PRIVATE KEY-----/.exec(s);
  if (key) return scrubLine(s.slice(0, key.index).replace(/["'`][^"'`]*$/, ""), ext) + key[0] + MASK;
  return scrubLine(s, ext);
}
