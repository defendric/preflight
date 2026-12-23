import { test } from "node:test";
import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { scan } from "../src/scanner.js";
import { isLocalTarget } from "../src/dast.js";

const here = dirname(fileURLToPath(import.meta.url));
const fixtures = join(here, "..", "fixtures");

test("vulnerable fixture is flagged as not shippable", () => {
  const r = scan(join(fixtures, "vulnerable-app"));
  assert.equal(r.score, 0, "vulnerable app should score 0");
  assert.ok(r.findings.length > 5, "should produce many findings");
  assert.ok(r.findings.some((f) => f.severity === "critical"), "should have a critical");
});

test("clean fixture scores 100 with no findings", () => {
  const r = scan(join(fixtures, "safe-app"));
  assert.equal(r.score, 100, "clean app should score 100");
  assert.equal(r.findings.length, 0, "clean app should have no findings");
});

test("live-scan guard: real local hosts are allowed", () => {
  for (const h of ["localhost", "127.0.0.1", "192.168.1.5", "10.0.0.2", "172.16.0.9", "app.localhost"]) {
    assert.equal(isLocalTarget(h), true, `${h} should be treated as local`);
  }
});

test("live-scan guard: spoofed/remote hosts are rejected (SSRF guard)", () => {
  for (const h of [
    "127.0.0.1.evil.com",
    "10.0.0.1.attacker.com",
    "192.168.1.1.attacker.com",
    "169.254.169.254.evil.com",
    "100.64.0.1.evil.com",
    "localhost.evil.com",
    "evil.com",
    "example.com",
  ]) {
    assert.equal(isLocalTarget(h), false, `${h} must NOT be treated as local`);
  }
});
