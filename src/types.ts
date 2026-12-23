/**
 * Core types for defendric-scan.
 * A Finding is one security issue found in the project.
 */

export type Severity = "critical" | "high" | "medium" | "low" | "info";

export type Confidence = "high" | "medium" | "low";

export interface Finding {
  /** Stable id of the rule that produced this, e.g. "DS-ENV-001". */
  ruleId: string;
  /** Short human title. */
  title: string;
  severity: Severity;
  confidence: Confidence;
  /** OWASP Top 10 2021 category key, e.g. "A05:2021". */
  owasp?: string;
  cwe?: string;
  /** File path relative to the scanned root. May be omitted for repo-wide findings. */
  file?: string;
  /** 1-based line number, when known. */
  line?: number;
  /** A short, redacted snippet of the offending code (never a raw secret). */
  snippet?: string;
  /** Plain-English explanation aimed at a non-security developer. */
  description: string;
  /** Concrete fix. */
  remediation: string;
  references?: string[];
}

/** A text file loaded into memory for scanning. */
export interface SourceFile {
  /** Path relative to the scan root, using forward slashes. */
  rel: string;
  /** Absolute path on disk. */
  abs: string;
  /** File contents (UTF-8). */
  text: string;
  /** Lower-cased basename, e.g. "next.config.js". */
  base: string;
  /** Extension without the dot, lower-cased, e.g. "ts". */
  ext: string;
}

/** Everything a check needs to inspect the project. */
export interface ScanContext {
  /** Absolute path of the scanned project root. */
  root: string;
  /** All text files that were loaded (binaries and ignored dirs excluded). */
  files: SourceFile[];
  /** Raw list of every path that exists under root (relative), files and dirs. */
  allPaths: Set<string>;
  /** Detected frameworks/stacks, e.g. {"nextjs", "supabase", "express"}. */
  stacks: Set<string>;
  /** Contents of .gitignore if present, split into trimmed non-empty lines. */
  gitignore: string[];
  /** Convenience: return the 1-based line number of a character index in text. */
  lineOf(text: string, index: number): number;
}

export interface Check {
  id: string;
  title: string;
  /** Run the check and return any findings. */
  run(ctx: ScanContext): Finding[];
}

export interface ScanResult {
  root: string;
  stacks: string[];
  filesScanned: number;
  findings: Finding[];
  score: number;
  grade: string;
  summary: Record<Severity, number>;
  generatedAt: string;
}
