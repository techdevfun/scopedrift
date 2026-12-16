# Examples

All examples are synthetic. Hosts use example.com (RFC 2606 reserved)
and 203.0.113.0/28 (TEST-NET-3, RFC 5737 documentation range). No real
system is named, and nothing here authorizes testing anything.

- `scope-clean.json` - a tight scope: named approver, authorization
  reference, 7-day window, port- and path-constrained targets, an
  exclusion, prohibited actions. Audits PASS when `--now` is inside
  the window (the demo and CI pin `--now` for reproducibility; the
  window dates are illustrative, so re-date them for real use).
- `scope-thin.json` - the thin shape a web form might write: one
  whole-host target, no window, no approver, no exclusions. Audits
  FAIL. This is the file shape scopedrift exists to catch.
- `scope-approved.json` and `scope-current-widened.json` - an approved
  scope and a quietly widened copy: a wildcard target added, a port
  opened, the exclusion dropped, the window stretched to 14 days, a
  prohibited action removed. `diff` reports WIDENED.
