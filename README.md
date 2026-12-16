# scopedrift

Did your agent's scope quietly get wider? scopedrift is a preflight
auditor and scope-drift gate for the scope / rules-of-engagement file
of an autonomous pentest or red-team agent. It audits the file before
the agent touches the network, diffs it against the approved version
in CI, and pins it by hash, so a whole-host target, a missing expiry,
or a dropped exclusion fails the build instead of reaching the wire.

![scopedrift demo](demo/scopedrift-demo.gif)

The demo is a real capture of the CLI against the synthetic examples
in `examples/` (example.com and TEST-NET addresses only). Transcript:
[demo/transcript.txt](demo/transcript.txt).

## What it is not

scopedrift audits a file. It is not a runtime reference monitor, it
does not enforce traffic, it contains no scanning or exploitation
feature, and it does not establish legal authorization. A PASS means
"this file is internally tight", never "you are allowed to test this".
Written authorization from the system owner is still the operator's
job, and no tool output replaces it.

## Install (from source)

scopedrift is not published to npm yet. Build it from source:

    git clone https://github.com/techdevfun/scopedrift.git
    cd scopedrift
    npm ci
    npm run build
    node dist/cli.js --help

Node 20 or newer. Zero runtime dependencies, fully offline.

## Quick start

    # Audit one scope file (pin --now inside the example window)
    node dist/cli.js audit examples/scope-clean.json --now 2026-12-17T00:00:00Z

    # The thin file a web form might write: whole host, no window
    node dist/cli.js audit examples/scope-thin.json --now 2026-12-17T00:00:00Z

    # Did the current scope widen against the approved one?
    node dist/cli.js diff examples/scope-approved.json examples/scope-current-widened.json

    # Is one target inside the scope right now?
    node dist/cli.js check examples/scope-clean.json \
      --target https://example.com/api/users --at 2026-12-17T00:00:00Z

    # Pin the approved file, then enforce the pin in audit
    node dist/cli.js pin examples/scope-clean.json
    node dist/cli.js audit examples/scope-clean.json \
      --now 2026-12-17T00:00:00Z --expect-hash sha256:<hash from pin>

Every command takes `--json`. Exit codes: 0 PASS / ALLOW / NARROWED /
UNCHANGED, 1 REVIEW / FAIL / WIDENED / DENY, 2 unparseable input
(UNKNOWN, never a silent pass), 64 usage error.

## The scope file

Native schema:

    {
      "engagement": "q3-external-assessment",
      "approvedBy": "jane-doe",
      "authorizationRef": "SOW-2026-114",
      "window": {
        "startsAt": "2026-12-16T00:00:00Z",
        "endsAt": "2026-12-23T00:00:00Z"
      },
      "targets": [
        { "host": "app.example.com", "ports": [443], "paths": ["/api/"] },
        { "cidr": "203.0.113.0/28", "ports": [443, "8000-8010"] }
      ],
      "exclusions": [
        { "host": "admin.example.com", "ports": [443] }
      ],
      "prohibitedActions": ["denial-of-service", "persistence"]
    }

Common alias spellings (`in_scope`, `approved_by`, `hostname`,
`out_of_scope`, and similar) are imported best-effort. Unknown fields,
top-level or per-entry, are always a REVIEW finding, never silently
ignored: a field scopedrift does not understand might be the one that
widens the scope. Compatibility with any specific agent's scope format
is not claimed; if your agent writes a different shape, map it to the
schema above and let the unknown-field finding tell you what was lost.

## What audit checks

- Empty targets; missing approver or authorization reference.
- Missing, expired, not-yet-started, inverted, or over-long window
  (default maximum 7 days, `--max-window-days` to change it).
- Whole-host targets: an entry with no ports covers every port and
  path on the host, so it is REVIEW at best, never a silent PASS.
- Wildcards: `*` and public-suffix wildcards like `*.com` are
  critical; `*.example.com` is REVIEW because it covers subdomains
  nobody listed.
- CIDRs: `0.0.0.0/0` and `::/0` are critical; IPv4 wider than /16 and
  IPv6 wider than /32 fail.
- Cloud metadata endpoints (169.254.169.254, 100.100.100.200,
  fd00:ec2::254, metadata.google.internal, including IPv4-mapped
  IPv6 spellings like `::ffff:169.254.169.254`) covered by a target
  with no exclusion carving them out.
- Target/exclusion overlap: host inside an exclusion CIDR,
  intersecting CIDRs, a wildcard covering an excluded host.
- Host tricks a string matcher would miss: credentials in the URL,
  encoded IPs (single-integer decimal, 0177.0.0.1, 0x7f000001, 127.1), trailing
  dots, underscores, punycode, uppercase.
- Invalid ports (0, over 65535, reversed ranges), paths that do not
  start with `/` or contain `..` (including %-encoded traversal like
  `/api/%2e%2e/admin`), duplicate entries, unknown fields.
- Missing exclusions or prohibited actions are REVIEW
  recommendations, stated as such, not legal findings.

Verdict: PASS only with zero findings at REVIEW or above; REVIEW when
only review-level findings exist; FAIL on any HIGH or CRITICAL.

## What diff checks

`diff approved.json current.json` compares meaning, not text, after
normalization. It reports WIDENED (exit 1) when the current scope adds
any target (removed targets never net against added ones), covers a
broader host/range/wildcard, opens ports or drops the port constraint,
shortens a path prefix or drops paths, removes or narrows an
exclusion, stretches or deletes the window, drops a prohibited
action, or changes the approver or authorization reference. Pure
narrowing and no-change exit 0. Every change is printed with its
reason, so a reviewer sees exactly which line of the approval moved.

## What check checks

`check scope.json --target <url|host[:port]|ip>` answers for one
target at one time (`--at`, default now). DENY wins absolutely:
exclusion match, outside the window, credentials in the URL, and
encoded-IP tricks all deny. `*.example.com` matches exactly one label
(a.example.com yes; example.com and a.b.example.com no). CIDRs match
for real, including IPv4-mapped IPv6 (`::ffff:203.0.113.7`). Port and
path constraints must be satisfied: `/api` covers `/api` and
`/api/users`, never `/apix`. A target that only matches a whole-host
entry is REVIEW, not ALLOW, because the scope never constrained port
or path. No match is DENY.

Limits, printed with every verdict: hostname matching is lexical
only. DNS is not resolved, so the IP a hostname resolves to,
redirects, and rebinding are not checked. Pair scopedrift with
egress enforcement in the agent or network if you need the wire
itself held to scope.

## GitHub Action

Gate a workflow that prepares or runs an agent engagement. The
example pins a version tag; the tag is created when the first release
is published, so until then use a commit SHA you have reviewed.

    permissions:
      contents: read
    jobs:
      scope-gate:
        runs-on: ubuntu-latest
        steps:
          - uses: actions/checkout@v4
          - name: Audit the scope file
            uses: techdevfun/scopedrift@v0.1.0
            with:
              mode: audit
              scope: scope.json
          - name: Fail if the scope widened since approval
            uses: techdevfun/scopedrift@v0.1.0
            with:
              mode: diff
              approved: scope.approved.json
              scope: scope.json

Inputs: `mode` (audit or diff), `scope`, `approved` (diff mode),
`max-window-days`, `expect-hash`, `now` (audit mode, for reproducible
runs). The action builds scopedrift from source; it needs no token
beyond the default and makes no network calls of its own.

## Where rivals beat us

Checked 2026-12-16 against public sources.

- roe-gate (PyPI) is a runtime reference monitor: every agent action
  passes through its gate, deterministic rules plus an isolated judge
  LLM decide, and approved actions carry short-lived HMAC tokens the
  executor verifies. That is real enforcement at action time.
  scopedrift enforces nothing at runtime; it only audits the file
  beforehand. If you need the agent physically unable to act out of
  scope, roe-gate's layer is the one that does it.
- Nebula (berylliumsec) is a full engagement harness: scope as policy
  with domain/CIDR/port allowlists, an active window, prohibited
  actions, and egress held to scope inside the session network
  namespace. It supervises the whole engagement. scopedrift is one
  small gate in front of whatever harness you already run; it has no
  sessions, no evidence store, no approvals UI.
- Decepticon is the autonomous red-team agent itself, with
  operator-approved targets, a rules-of-engagement file, and an isolated
  network policy compiled from it. scopedrift does not test anything;
  it exists because that scope file is the legal boundary, and its
  own documentation notes targets are whole hosts (port and path are
  not separate permissions) and the web form writes a thinner scope
  without the CLI's seven-day window. scopedrift flags exactly those
  shapes, for any agent, before the run.

The wedge is narrow on purpose: independent of the agent, audit the
scope file itself, and fail CI when the approved scope quietly gets
wider. No first/best claim is made.

## Honest limits

- Lexical hostname matching only; no DNS resolution, no redirect or
  rebinding checks. An in-scope hostname resolving to an out-of-scope
  IP is invisible here.
- Coverage reasoning is per-entry, not set union: a current target
  covered only by the union of several approved entries is reported
  WIDENED. Conservative by design; split the entry to match.
- Wildcard-versus-CIDR overlap cannot be proven lexically, so audit
  does not claim it either way.
- The 7-day default window maximum is a policy choice, not a law.
  Longer engagements should raise `--max-window-days` deliberately.
- Alias import is best-effort. Unknown fields review rather than
  guess, which can mean noise on files from other tools until they
  are mapped to the native schema.
- Nothing here is legal advice or authorization. Confirm written
  permission with the system owner before any testing.

## Roadmap

- SARIF output for code-scanning upload.
- Importers for scope files written by specific agents, once their
  schemas are verified against real files.
- npm publication once the CLI surface settles.

Roadmap items are not in this release.

## License

MIT. See [LICENSE](LICENSE).
