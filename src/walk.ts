import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, extname, basename, sep } from "node:path";
import type { ScanContext, SourceFile } from "./types.js";

/** Directories we never descend into. */
const SKIP_DIRS = new Set([
  "node_modules",
  ".git",
  ".next",
  ".nuxt",
  ".svelte-kit",
  "dist",
  "build",
  "out",
  "coverage",
  ".turbo",
  ".vercel",
  ".cache",
  "vendor",
  "__pycache__",
  ".venv",
  "venv",
  ".mypy_cache",
  ".pytest_cache",
  "target",
  ".idea",
  ".vscode",
]);

/** Extensions we treat as scannable text. */
const TEXT_EXT = new Set([
  "js", "jsx", "ts", "tsx", "mjs", "cjs", "vue", "svelte",
  "py", "rb", "go", "php", "java",
  "json", "yml", "yaml", "toml", "ini", "env", "conf", "config",
  "sql", "prisma", "graphql",
  "html", "htm",
  "sh", "bash", "zsh",
  "md", "txt",
  "dockerfile",
]);

/** Files that are always text regardless of extension. */
const TEXT_BASENAMES = new Set([
  "dockerfile",
  ".env",
  ".gitignore",
  ".dockerignore",
  "procfile",
  "makefile",
]);

const MAX_FILE_BYTES = 1_000_000; // skip files larger than ~1 MB
const MAX_FILES = 20_000;

function isTextFile(base: string, ext: string): boolean {
  if (TEXT_BASENAMES.has(base)) return true;
  if (base.startsWith(".env")) return true; // .env.local, .env.production, ...
  return TEXT_EXT.has(ext);
}

export function buildContext(root: string): ScanContext {
  const files: SourceFile[] = [];
  const allPaths = new Set<string>();
  const stacks = new Set<string>();
  let count = 0;

  function walk(dir: string): void {
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (count >= MAX_FILES) return;
      const abs = join(dir, entry.name);
      const rel = relative(root, abs).split(sep).join("/");
      allPaths.add(rel);

      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name)) continue;
        walk(abs);
        continue;
      }
      if (!entry.isFile()) continue;

      const base = entry.name.toLowerCase();
      const ext = extname(entry.name).slice(1).toLowerCase();
      if (!isTextFile(base, ext)) continue;

      let size = 0;
      try {
        size = statSync(abs).size;
      } catch {
        continue;
      }
      if (size > MAX_FILE_BYTES) continue;

      let text: string;
      try {
        text = readFileSync(abs, "utf8");
      } catch {
        continue;
      }
      files.push({ rel, abs, text, base, ext });
      count++;
    }
  }

  walk(root);
  detectStacks(files, allPaths, stacks);

  const gitignore = readGitignore(files);

  return {
    root,
    files,
    allPaths,
    stacks,
    gitignore,
    lineOf(text: string, index: number): number {
      let line = 1;
      for (let i = 0; i < index && i < text.length; i++) {
        if (text.charCodeAt(i) === 10) line++;
      }
      return line;
    },
  };
}

function readGitignore(files: SourceFile[]): string[] {
  const gi = files.find((f) => f.rel === ".gitignore");
  if (!gi) return [];
  return gi.text
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0 && !l.startsWith("#"));
}

function detectStacks(
  files: SourceFile[],
  allPaths: Set<string>,
  stacks: Set<string>,
): void {
  const pkg = files.find((f) => f.rel === "package.json");
  if (pkg) {
    stacks.add("node");
    const t = pkg.text;
    if (/"next"\s*:/.test(t)) stacks.add("nextjs");
    if (/"express"\s*:/.test(t)) stacks.add("express");
    if (/"@supabase\/supabase-js"\s*:/.test(t)) stacks.add("supabase");
    if (/"vue"\s*:/.test(t)) stacks.add("vue");
    if (/"svelte"\s*:/.test(t)) stacks.add("svelte");
    if (/"react"\s*:/.test(t)) stacks.add("react");
    if (/"fastify"\s*:/.test(t)) stacks.add("fastify");
  }
  if (allPaths.has("next.config.js") || allPaths.has("next.config.mjs") || allPaths.has("next.config.ts")) {
    stacks.add("nextjs");
  }
  if (files.some((f) => f.rel === "requirements.txt" || f.base === "pyproject.toml" || f.ext === "py")) {
    stacks.add("python");
  }
  if (files.some((f) => /from\s+fastapi|import\s+fastapi/.test(f.text))) stacks.add("fastapi");
  if (files.some((f) => /django/i.test(f.text) && f.ext === "py")) stacks.add("django");
  if (files.some((f) => /from\s+flask|import\s+Flask/.test(f.text))) stacks.add("flask");
  if (files.some((f) => /supabase/i.test(f.text))) stacks.add("supabase");
  if (allPaths.has("Dockerfile") || allPaths.has("dockerfile")) stacks.add("docker");
}
