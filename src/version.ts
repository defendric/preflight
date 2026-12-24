import { readFileSync } from "node:fs";

/** The published version, read from package.json so it can never drift from the release. */
export const VERSION: string = (
  JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")) as { version: string }
).version;
