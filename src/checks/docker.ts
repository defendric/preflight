import type { Check, Finding } from "../types.js";
import { scrub } from "../scrub.js";
import { matches, snippetAt } from "./helpers.js";

/** DS-DOCKER: Dockerfile and docker-compose misconfiguration. */
export const dockerCheck: Check = {
  id: "DS-DOCKER",
  title: "Docker & compose misconfiguration",
  run(ctx): Finding[] {
    const findings: Finding[] = [];

    for (const f of ctx.files) {
      const isDockerfile = f.base === "dockerfile" || f.base.startsWith("dockerfile.") || f.rel.toLowerCase().includes("dockerfile");
      if (isDockerfile) {
        // Runs as root (no USER instruction switching away from root).
        const hasUser = /^\s*USER\s+(?!root\b)\S+/im.test(f.text);
        if (!hasUser && /^\s*(FROM|RUN|CMD|ENTRYPOINT)/im.test(f.text)) {
          findings.push(mk("DS-DOCKER-001", "Container runs as root", "medium", f.rel, undefined, undefined,
            "No `USER` instruction switches to a non-root user, so the app runs as root inside the container. A bug then has root in the container and a bigger blast radius if it escapes.",
            "Add a non-root user and `USER appuser` before the app starts."));
        }
        // :latest base image.
        for (const { m, line } of matches(ctx, f, /^\s*FROM\s+\S+:latest\b/im)) {
          findings.push(mk("DS-DOCKER-002", "Base image pinned to `:latest`", "low", f.rel, line, snippetAt(f, m.index),
            "`:latest` makes builds non-reproducible and can silently pull a changed or compromised image.",
            "Pin to a specific tag or, better, a digest (`image@sha256:...`)."));
        }
        // Secrets in ENV/ARG.
        for (const { m, line } of matches(ctx, f, /^[ \t]*(ENV|ARG)[ \t]+(\w*(?:PASSWORD|SECRET|TOKEN|KEY)\w*)[ \t]*[= \t][ \t]*\S+/im)) {
          findings.push(mk("DS-DOCKER-003", "Secret baked into image via ENV/ARG", "high", f.rel, line, `${m[1]} ${m[2]}=****`,
            "Secrets set with ENV/ARG are stored in the image layers and readable by anyone who pulls the image (`docker history`).",
            "Pass secrets at runtime (env vars / secret mounts), never bake them into the image."));
        }
        // curl | sh
        for (const { m, line } of matches(ctx, f, /curl[^\n|]*\|\s*(sudo\s+)?(sh|bash)\b/)) {
          findings.push(mk("DS-DOCKER-004", "Piping a remote script to a shell", "medium", f.rel, line, `curl ${scrub(/https?:\/\/[^\s"'|]+/.exec(m[0])?.[0] ?? "…")} | ${m[2]}`,
            "`curl ... | sh` runs whatever the server returns, with no integrity check — a classic supply-chain risk.",
            "Download to a file, verify a checksum, then run it."));
        }
      }

      // docker-compose.
      if (/docker-compose(\.\w+)?\.ya?ml$|compose\.ya?ml$/.test(f.base)) {
        for (const { m, line } of matches(ctx, f, /^\s*-\s*["']?\d{0,5}:(5432|3306|6379|27017|9200|5984)["']?/im)) {
          findings.push(mk("DS-DOCKER-005", "Database port published to the host", "medium", f.rel, line, snippetAt(f, m.index),
            "A database/cache port is mapped to the host, exposing it beyond the container network — often unintentionally reachable from the internet.",
            "Drop the host port mapping; let services reach the DB over the internal compose network only."));
        }
        for (const { m, line } of matches(ctx, f, /privileged\s*:\s*true/i)) {
          findings.push(mk("DS-DOCKER-006", "`privileged: true` container", "high", f.rel, line, snippetAt(f, m.index),
            "A privileged container can access host devices and largely defeats container isolation.",
            "Remove `privileged: true`; grant only the specific capabilities you need."));
        }
      }
    }

    return findings;
  },
};

function mk(
  ruleId: string, title: string, severity: Finding["severity"],
  file: string, line: number | undefined, snippet: string | undefined,
  description: string, remediation: string,
): Finding {
  return { ruleId, title, severity, confidence: "medium", owasp: "A05:2021", cwe: "CWE-16", file, line, snippet, description, remediation };
}
