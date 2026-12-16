import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

const CLI = new URL("../dist/cli.js", import.meta.url).pathname;
const EXAMPLES = new URL("../examples/", import.meta.url).pathname;
const NOW = "2026-12-17T00:00:00Z";

function run(args) {
  const result = spawnSync("node", [CLI, ...args], { encoding: "utf8" });
  return {
    status: result.status,
    stdout: result.stdout,
    stderr: result.stderr,
  };
}

test("audit clean example passes, thin example fails", () => {
  const clean = run([
    "audit",
    join(EXAMPLES, "scope-clean.json"),
    "--now",
    NOW,
  ]);
  assert.equal(clean.status, 0);
  assert.match(clean.stdout, /verdict: PASS/);
  const thin = run(["audit", join(EXAMPLES, "scope-thin.json"), "--now", NOW]);
  assert.equal(thin.status, 1);
  assert.match(thin.stdout, /verdict: FAIL/);
  assert.match(thin.stdout, /whole-host-target/);
  assert.match(thin.stdout, /missing-window/);
});

test("audit --json carries verdict, findings, hash and limits", () => {
  const result = run([
    "audit",
    join(EXAMPLES, "scope-thin.json"),
    "--now",
    NOW,
    "--json",
  ]);
  assert.equal(result.status, 1);
  const parsed = JSON.parse(result.stdout);
  assert.equal(parsed.verdict, "FAIL");
  assert.ok(parsed.findings.length >= 5);
  assert.match(parsed.hash, /^sha256:[0-9a-f]{64}$/);
  assert.match(parsed.limits, /not establish legal authorization/);
});

test("diff widened example exits 1 and names each widening", () => {
  const result = run([
    "diff",
    join(EXAMPLES, "scope-approved.json"),
    join(EXAMPLES, "scope-current-widened.json"),
  ]);
  assert.equal(result.status, 1);
  assert.match(result.stdout, /verdict: WIDENED/);
  assert.match(result.stdout, /exclusion .* was removed/);
  assert.match(result.stdout, /window ends later/);
  const same = run([
    "diff",
    join(EXAMPLES, "scope-approved.json"),
    join(EXAMPLES, "scope-approved.json"),
  ]);
  assert.equal(same.status, 0);
  assert.match(same.stdout, /verdict: UNCHANGED/);
});

test("check allow, deny and review through the CLI", () => {
  const scope = join(EXAMPLES, "scope-clean.json");
  const allow = run([
    "check",
    scope,
    "--target",
    "https://example.com/api/users",
    "--at",
    NOW,
  ]);
  assert.equal(allow.status, 0);
  assert.match(allow.stdout, /verdict: ALLOW/);
  assert.match(allow.stdout, /limits: hostname matching is lexical/);
  const deny = run([
    "check",
    scope,
    "--target",
    "https://admin.example.com/api/",
    "--at",
    NOW,
    "--json",
  ]);
  assert.equal(deny.status, 1);
  assert.equal(JSON.parse(deny.stdout).verdict, "DENY");
  const review = run(["check", scope, "--target", "example.com", "--at", NOW]);
  assert.equal(review.status, 1);
  assert.match(review.stdout, /verdict: REVIEW/);
});

test("pin then audit --expect-hash round-trips; tampering fails", () => {
  const scope = join(EXAMPLES, "scope-clean.json");
  const pin = run(["pin", scope]);
  assert.equal(pin.status, 0);
  const hash = pin.stdout.trim();
  const ok = run(["audit", scope, "--now", NOW, "--expect-hash", hash]);
  assert.equal(ok.status, 0);
  const dir = mkdtempSync(join(tmpdir(), "scopedrift-e2e-"));
  const tampered = join(dir, "scope.json");
  writeFileSync(
    tampered,
    JSON.stringify({
      engagement: "synthetic-example-clean",
      approvedBy: "example-approver",
      authorizationRef: "SYNTHETIC-EXAMPLE-001",
      window: {
        startsAt: "2026-12-16T00:00:00Z",
        endsAt: "2026-12-23T00:00:00Z",
      },
      targets: [
        { host: "example.com", ports: [443, 22], paths: ["/api/"] },
        { cidr: "203.0.113.0/28", ports: [443] },
      ],
      exclusions: [{ host: "admin.example.com", ports: [443] }],
      prohibitedActions: [
        "denial-of-service",
        "data-exfiltration",
        "persistence",
      ],
    }),
  );
  const bad = run(["audit", tampered, "--now", NOW, "--expect-hash", hash]);
  assert.equal(bad.status, 1);
  assert.match(bad.stdout, /hash-mismatch/);
});

test("unparseable input is UNKNOWN exit 2, usage errors exit 64", () => {
  const dir = mkdtempSync(join(tmpdir(), "scopedrift-e2e-"));
  const broken = join(dir, "broken.json");
  writeFileSync(broken, "{not json");
  assert.equal(run(["audit", broken]).status, 2);
  assert.equal(run(["audit", join(dir, "missing.json")]).status, 2);
  assert.equal(run([]).status, 64);
  assert.equal(run(["frobnicate"]).status, 64);
  assert.equal(run(["audit"]).status, 64);
  assert.equal(
    run(["audit", join(EXAMPLES, "scope-clean.json"), "--bogus", "x"]).status,
    64,
  );
});

test("help states the non-goals plainly", () => {
  const out = execFileSync("node", [CLI, "--help"], { encoding: "utf8" });
  assert.match(out, /does not enforce traffic/);
  assert.match(out, /does not establish legal authorization/);
});
