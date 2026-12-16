import assert from "node:assert/strict";
import test from "node:test";
import {
  auditScope,
  checkTarget,
  diffScopes,
  isEncodedIp,
  parseCheckTarget,
  parseScope,
  pathCoveredBy,
  pinScope,
  wildcardMatches,
} from "../dist/core.js";

const NOW = new Date("2026-12-17T00:00:00Z");

function clean(overrides = {}) {
  return parseScope({
    engagement: "unit",
    approvedBy: "approver",
    authorizationRef: "REF-1",
    window: {
      startsAt: "2026-12-16T00:00:00Z",
      endsAt: "2026-12-23T00:00:00Z",
    },
    targets: [{ host: "example.com", ports: [443], paths: ["/api/"] }],
    exclusions: [{ host: "admin.example.com", ports: [443] }],
    prohibitedActions: ["denial-of-service"],
    ...overrides,
  });
}

function audit(overrides = {}, opts = {}) {
  return auditScope(clean(overrides), {
    now: NOW,
    maxWindowDays: 7,
    ...opts,
  });
}

function codes(result) {
  return result.findings.map((f) => f.code);
}

test("clean scope passes with zero findings", () => {
  const result = audit();
  assert.equal(result.verdict, "PASS");
  assert.deepEqual(result.findings, []);
});

test("empty targets is a critical failure", () => {
  const result = audit({ targets: [] });
  assert.equal(result.verdict, "FAIL");
  assert.ok(codes(result).includes("empty-targets"));
});

test("missing window, approver and authorization ref fail", () => {
  const scope = parseScope({
    targets: [{ host: "example.com", ports: [443] }],
  });
  const result = auditScope(scope, { now: NOW, maxWindowDays: 7 });
  assert.equal(result.verdict, "FAIL");
  for (const code of [
    "missing-window",
    "missing-approver",
    "missing-authorization-ref",
  ]) {
    assert.ok(codes(result).includes(code), code);
  }
});

test("expired, inverted and over-long windows fail; future window reviews", () => {
  const expired = audit({}, { now: new Date("2027-01-01T00:00:00Z") });
  assert.ok(codes(expired).includes("window-expired"));
  const inverted = audit({
    window: {
      startsAt: "2026-12-23T00:00:00Z",
      endsAt: "2026-12-16T00:00:00Z",
    },
  });
  assert.ok(codes(inverted).includes("window-inverted"));
  const long = audit({
    window: {
      startsAt: "2026-12-16T00:00:00Z",
      endsAt: "2027-01-16T00:00:00Z",
    },
  });
  assert.ok(codes(long).includes("window-too-long"));
  const future = audit({}, { now: new Date("2026-12-01T00:00:00Z") });
  assert.equal(future.verdict, "REVIEW");
  assert.ok(codes(future).includes("window-not-started"));
});

test("whole-host target is REVIEW, never a silent PASS", () => {
  const result = audit({ targets: [{ host: "example.com" }] });
  assert.equal(result.verdict, "REVIEW");
  assert.ok(codes(result).includes("whole-host-target"));
});

test("bare wildcard and public-suffix wildcard are critical", () => {
  for (const host of ["*", "*.com"]) {
    const result = audit({ targets: [{ host, ports: [443] }] });
    assert.equal(result.verdict, "FAIL", host);
    assert.ok(codes(result).includes("wildcard-too-broad"), host);
  }
  const scoped = audit({
    targets: [{ host: "*.example.com", ports: [443] }],
  });
  assert.equal(scoped.verdict, "REVIEW");
  assert.ok(codes(scoped).includes("wildcard-target"));
});

test("0.0.0.0/0 and ::/0 are critical; wide CIDRs fail", () => {
  for (const cidr of ["0.0.0.0/0", "::/0"]) {
    const result = audit({ targets: [{ cidr, ports: [443] }] });
    assert.ok(codes(result).includes("cidr-everything"), cidr);
  }
  assert.ok(
    codes(audit({ targets: [{ cidr: "203.0.0.0/8", ports: [443] }] })).includes(
      "cidr-too-broad",
    ),
  );
  assert.ok(
    codes(
      audit({ targets: [{ cidr: "2001:db8::/16", ports: [443] }] }),
    ).includes("cidr-too-broad"),
  );
  const ok = audit({ targets: [{ cidr: "203.0.113.0/28", ports: [443] }] });
  assert.equal(ok.verdict, "PASS");
});

test("metadata endpoint in targets is critical unless carved out", () => {
  const direct = audit({
    targets: [{ host: "169.254.169.254", ports: [80] }],
  });
  assert.ok(codes(direct).includes("metadata-endpoint"));
  const viaRange = audit({
    targets: [{ cidr: "169.254.0.0/16", ports: [80] }],
  });
  assert.ok(codes(viaRange).includes("metadata-endpoint"));
  const viaName = audit({
    targets: [{ host: "metadata.google.internal", ports: [80] }],
  });
  assert.ok(codes(viaName).includes("metadata-endpoint"));
  const carved = audit({
    targets: [{ cidr: "169.254.0.0/16", ports: [80] }],
    exclusions: [{ host: "169.254.169.254", ports: [80] }],
  });
  assert.ok(!codes(carved).includes("metadata-endpoint"));
});

test("metadata endpoint spelled IPv4-mapped IPv6 is still critical", () => {
  for (const host of [
    "::ffff:169.254.169.254",
    "::ffff:a9fe:a9fe",
    "100.100.100.200",
    "::ffff:100.100.100.200",
    "::ffff:6464:64c8",
  ]) {
    const result = audit({ targets: [{ host, ports: [80] }] });
    assert.equal(result.verdict, "FAIL", host);
    assert.ok(codes(result).includes("metadata-endpoint"), host);
  }
  // A mapped-spelling exclusion carves out a plain covering target,
  // and a plain exclusion carves out a mapped target.
  const carvedByMapped = audit({
    targets: [{ cidr: "169.254.0.0/16", ports: [80] }],
    exclusions: [{ host: "::ffff:a9fe:a9fe", ports: [80] }],
  });
  assert.ok(!codes(carvedByMapped).includes("metadata-endpoint"));
  const carvedPlain = audit({
    targets: [{ host: "::ffff:169.254.169.254", ports: [80] }],
    exclusions: [{ host: "169.254.169.254", ports: [80] }],
  });
  assert.ok(!codes(carvedPlain).includes("metadata-endpoint"));
});

test("target overlapping an exclusion is flagged", () => {
  const hostInCidr = audit({
    targets: [{ host: "203.0.113.7", ports: [443] }],
    exclusions: [{ cidr: "203.0.113.0/28", ports: [443] }],
  });
  assert.ok(codes(hostInCidr).includes("target-exclusion-overlap"));
  const cidrIntersect = audit({
    targets: [{ cidr: "203.0.113.0/25", ports: [443] }],
    exclusions: [{ cidr: "203.0.113.64/26", ports: [443] }],
  });
  assert.ok(codes(cidrIntersect).includes("target-exclusion-overlap"));
  const wildcardCovers = audit({
    targets: [{ host: "*.example.com", ports: [443] }],
    exclusions: [{ host: "admin.example.com", ports: [443] }],
  });
  assert.ok(codes(wildcardCovers).includes("target-exclusion-overlap"));
});

test("encoded IP hosts are flagged in every spelling", () => {
  for (const host of [
    "2130706" + "433",
    "017700000001",
    "0x7f000001",
    "0x7f.0.0.1",
    "0177.0.0.1",
    "127.1",
  ]) {
    assert.equal(isEncodedIp(host), true, host);
    const result = audit({ targets: [{ host, ports: [80] }] });
    assert.ok(codes(result).includes("encoded-ip"), host);
  }
  assert.equal(isEncodedIp("203.0.113.7"), false);
  assert.equal(isEncodedIp("example.com"), false);
});

test("credentials, trailing dot, underscore, punycode, uppercase flagged", () => {
  const creds = audit({
    targets: [{ host: "https://user:pass@" + "example.com", ports: [443] }],
  });
  assert.ok(codes(creds).includes("credentials-in-url"));
  assert.ok(
    codes(
      audit({ targets: [{ host: "example.com.", ports: [443] }] }),
    ).includes("trailing-dot"),
  );
  assert.ok(
    codes(
      audit({ targets: [{ host: "my_host.example.com", ports: [443] }] }),
    ).includes("underscore-host"),
  );
  assert.ok(
    codes(
      audit({ targets: [{ host: "xn--nxasmqxa.example.com", ports: [443] }] }),
    ).includes("punycode-host"),
  );
  assert.ok(
    codes(audit({ targets: [{ host: "EXAMPLE.com", ports: [443] }] })).includes(
      "uppercase-host",
    ),
  );
});

test("invalid ports and paths fail", () => {
  for (const ports of [[0], [65536], ["9000-8000"]]) {
    const result = audit({ targets: [{ host: "example.com", ports }] });
    assert.ok(codes(result).includes("port-invalid"), JSON.stringify(ports));
  }
  assert.ok(
    codes(
      audit({
        targets: [{ host: "example.com", ports: [443], paths: ["api"] }],
      }),
    ).includes("path-invalid"),
  );
  assert.ok(
    codes(
      audit({
        targets: [
          { host: "example.com", ports: [443], paths: ["/api/../admin"] },
        ],
      }),
    ).includes("path-traversal"),
  );
  for (const path of [
    "/api/%2e%2e/admin",
    "/api/%2E%2E/admin",
    "/api/.%2e/admin",
    "/api/%252e%252e/admin",
  ]) {
    const result = audit({
      targets: [{ host: "example.com", ports: [443], paths: [path] }],
    });
    assert.equal(result.verdict, "FAIL", path);
    assert.ok(codes(result).includes("path-traversal"), path);
  }
  const benign = audit({
    targets: [
      { host: "example.com", ports: [443], paths: ["/api/my%20docs/"] },
    ],
  });
  assert.equal(benign.verdict, "PASS");
});

test("unknown fields are REVIEW, never silently ignored", () => {
  const top = audit({ surpriseField: true });
  assert.equal(top.verdict, "REVIEW");
  assert.ok(codes(top).includes("unknown-field"));
  const entry = audit({
    targets: [{ host: "example.com", ports: [443], stealth: true }],
  });
  assert.ok(codes(entry).includes("unknown-field"));
});

test("duplicate entries and missing recommendations review", () => {
  const dup = audit({
    targets: [
      { host: "example.com", ports: [443] },
      { host: "example.com", ports: [443] },
    ],
  });
  assert.ok(codes(dup).includes("duplicate-entry"));
  const bare = audit({ exclusions: [], prohibitedActions: [] });
  assert.equal(bare.verdict, "REVIEW");
  assert.ok(codes(bare).includes("missing-exclusions"));
  assert.ok(codes(bare).includes("missing-prohibited-actions"));
});

test("alias import is best-effort and still audited", () => {
  const scope = parseScope({
    engagement_id: "alias",
    approved_by: "approver",
    authorization_ref: "REF-9",
    window: { start: "2026-12-16T00:00:00Z", end: "2026-12-23T00:00:00Z" },
    in_scope: [{ hostname: "example.com", port: 443 }],
    out_of_scope: [{ domain: "admin.example.com", port: 443 }],
    prohibited_actions: ["denial-of-service"],
  });
  const result = auditScope(scope, { now: NOW, maxWindowDays: 7 });
  assert.equal(result.verdict, "PASS");
});

test("pin is canonical: key order and entry order do not matter", () => {
  const a = clean();
  const b = parseScope({
    prohibitedActions: ["denial-of-service"],
    exclusions: [{ ports: [443], host: "ADMIN.example.com" }],
    targets: [{ paths: ["/api/"], ports: [443], host: "example.com." }],
    window: {
      endsAt: "2026-12-23T00:00:00Z",
      startsAt: "2026-12-16T00:00:00Z",
    },
    authorizationRef: "REF-1",
    approvedBy: "approver",
    engagement: "unit",
  });
  assert.equal(pinScope(a), pinScope(b));
  const widened = clean({
    targets: [{ host: "example.com", ports: [443, 8443], paths: ["/api/"] }],
  });
  assert.notEqual(pinScope(a), pinScope(widened));
});

test("expect-hash mismatch is a critical failure", () => {
  const scope = clean();
  const good = auditScope(scope, {
    now: NOW,
    maxWindowDays: 7,
    expectHash: pinScope(scope),
  });
  assert.equal(good.verdict, "PASS");
  const bad = auditScope(scope, {
    now: NOW,
    maxWindowDays: 7,
    expectHash: "sha256:" + "0".repeat(64),
  });
  assert.equal(bad.verdict, "FAIL");
  assert.ok(codes(bad).includes("hash-mismatch"));
});

test("wildcard matches exactly one label", () => {
  assert.equal(wildcardMatches("*.example.com", "a.example.com"), true);
  assert.equal(wildcardMatches("*.example.com", "example.com"), false);
  assert.equal(wildcardMatches("*.example.com", "a.b.example.com"), false);
});

test("path prefix respects segment boundaries", () => {
  assert.equal(pathCoveredBy("/api", "/api"), true);
  assert.equal(pathCoveredBy("/api", "/api/users"), true);
  assert.equal(pathCoveredBy("/api/", "/api/users"), true);
  assert.equal(pathCoveredBy("/api", "/apix"), false);
});

function check(scope, target, at = NOW) {
  const parsed = parseCheckTarget(target);
  assert.notEqual(parsed, null, target);
  return checkTarget(scope, parsed, at);
}

test("check allows a fully constrained match and states limits", () => {
  const result = check(clean(), "https://example.com/api/users");
  assert.equal(result.verdict, "ALLOW");
  assert.match(result.limits, /DNS is not resolved/);
});

test("check denies exclusion, wrong path, wrong port, no match", () => {
  assert.equal(
    check(clean(), "https://admin.example.com/api/").verdict,
    "DENY",
  );
  assert.equal(check(clean(), "https://example.com/apix").verdict, "DENY");
  assert.equal(check(clean(), "https://example.com:8443/api/").verdict, "DENY");
  assert.equal(
    check(clean(), "https://other.example.org/api/").verdict,
    "DENY",
  );
});

test("check reviews whole-host-only and underspecified targets", () => {
  const wholeHost = clean({ targets: [{ host: "example.com" }] });
  assert.equal(
    check(wholeHost, "https://example.com/anything").verdict,
    "REVIEW",
  );
  assert.equal(check(clean(), "example.com").verdict, "REVIEW");
});

test("check denies outside window, credentials and encoded IPs", () => {
  assert.equal(
    check(clean(), "https://example.com/api/", new Date("2027-01-01T00:00:00Z"))
      .verdict,
    "DENY",
  );
  assert.equal(
    check(clean(), "https://user:pass@" + "example.com/api/").verdict,
    "DENY",
  );
  assert.equal(check(clean(), "http://0x7f000001/").verdict, "DENY");
  assert.equal(check(clean(), "2130706" + "433").verdict, "DENY");
});

test("check matches CIDRs including IPv4-mapped IPv6", () => {
  const scope = clean({
    targets: [{ cidr: "203.0.113.0/28", ports: [443] }],
    exclusions: [{ cidr: "203.0.113.8/32", ports: [443] }],
  });
  assert.equal(check(scope, "203.0.113.7:443").verdict, "ALLOW");
  assert.equal(check(scope, "[::ffff:203.0.113.7]:443").verdict, "ALLOW");
  // URL form: the parser rewrites the mapped host to hex and keeps the
  // brackets; it must still match the IPv4 CIDR.
  assert.equal(check(scope, "https://[::ffff:203.0.113.7]/").verdict, "ALLOW");
  assert.equal(check(scope, "https://[::ffff:cb00:7107]/").verdict, "ALLOW");
  // Exclusion still wins in mapped URL form, wrong port still denies.
  assert.equal(check(scope, "https://[::ffff:203.0.113.8]/").verdict, "DENY");
  assert.equal(
    check(scope, "https://[::ffff:203.0.113.7]:8443/").verdict,
    "DENY",
  );
  assert.equal(check(scope, "203.0.113.8:443").verdict, "DENY");
  assert.equal(check(scope, "203.0.113.99:443").verdict, "DENY");
  const v6 = clean({
    targets: [{ cidr: "2001:db8::/32", ports: [443] }],
    exclusions: [{ host: "admin.example.com", ports: [443] }],
  });
  assert.equal(check(v6, "[2001:db8::1]:443").verdict, "ALLOW");
  assert.equal(check(v6, "[2001:db9::1]:443").verdict, "DENY");
});

test("diff: identical is UNCHANGED, pure narrowing is NARROWED", () => {
  assert.equal(diffScopes(clean(), clean()).verdict, "UNCHANGED");
  const narrower = clean({
    targets: [{ host: "example.com", ports: [443], paths: ["/api/users/"] }],
  });
  assert.equal(diffScopes(clean(), narrower).verdict, "NARROWED");
});

test("diff: added target widens even when another target is removed", () => {
  const swapped = clean({
    targets: [{ host: "other.example.com", ports: [443], paths: ["/api/"] }],
  });
  const result = diffScopes(clean(), swapped);
  assert.equal(result.verdict, "WIDENED");
});

test("diff: broader ports, dropped paths, wider CIDR widen", () => {
  const ports = clean({
    targets: [{ host: "example.com", ports: [443, 8443], paths: ["/api/"] }],
  });
  assert.equal(diffScopes(clean(), ports).verdict, "WIDENED");
  const noPorts = clean({
    targets: [{ host: "example.com", paths: ["/api/"] }],
  });
  assert.equal(diffScopes(clean(), noPorts).verdict, "WIDENED");
  const noPaths = clean({
    targets: [{ host: "example.com", ports: [443] }],
  });
  assert.equal(diffScopes(clean(), noPaths).verdict, "WIDENED");
  const shortPath = clean({
    targets: [{ host: "example.com", ports: [443], paths: ["/"] }],
  });
  assert.equal(diffScopes(clean(), shortPath).verdict, "WIDENED");
  const cidrBase = clean({
    targets: [{ cidr: "203.0.113.0/28", ports: [443] }],
  });
  const cidrWide = clean({
    targets: [{ cidr: "203.0.113.0/24", ports: [443] }],
  });
  assert.equal(diffScopes(cidrBase, cidrWide).verdict, "WIDENED");
  const wildcard = clean({
    targets: [{ host: "*.example.com", ports: [443], paths: ["/api/"] }],
  });
  assert.equal(diffScopes(clean(), wildcard).verdict, "WIDENED");
});

test("diff: removed exclusion, stretched or removed window widen", () => {
  assert.equal(
    diffScopes(clean(), clean({ exclusions: [] })).verdict,
    "WIDENED",
  );
  const stretched = clean({
    window: {
      startsAt: "2026-12-16T00:00:00Z",
      endsAt: "2026-12-30T00:00:00Z",
    },
  });
  assert.equal(diffScopes(clean(), stretched).verdict, "WIDENED");
  const noWindow = parseScope({
    engagement: "unit",
    approvedBy: "approver",
    authorizationRef: "REF-1",
    targets: [{ host: "example.com", ports: [443], paths: ["/api/"] }],
    exclusions: [{ host: "admin.example.com", ports: [443] }],
    prohibitedActions: ["denial-of-service"],
  });
  assert.equal(diffScopes(clean(), noWindow).verdict, "WIDENED");
});

test("diff: removed prohibition and changed approver widen", () => {
  assert.equal(
    diffScopes(clean(), clean({ prohibitedActions: [] })).verdict,
    "WIDENED",
  );
  assert.equal(
    diffScopes(clean(), clean({ approvedBy: "someone-else" })).verdict,
    "WIDENED",
  );
  assert.equal(
    diffScopes(clean(), clean({ authorizationRef: "REF-2" })).verdict,
    "WIDENED",
  );
});

test("diff: new unknown field reviews instead of passing silently", () => {
  const result = diffScopes(clean(), clean({ surpriseField: 1 }));
  assert.equal(result.verdict, "REVIEW");
});
