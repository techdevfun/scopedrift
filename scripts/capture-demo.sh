#!/usr/bin/env bash
# Capture a real transcript from live CLI runs against the synthetic
# examples in examples/. Never hand-edit the output; the only transform
# is stripping this machine's absolute repo path so the transcript
# shows the relative commands a user would type. --now/--at are pinned
# inside the synthetic example window for reproducibility.
set -u
cd "$(dirname "$0")/.."
npm run build >/dev/null
out="demo/transcript.txt"
: > "$out"
run() {
  printf '$ node dist/cli.js' >> "$out"
  for arg in "$@"; do
    case "$arg" in
      *[!A-Za-z0-9_@%+=:,./-]*)
        printf ' "%s"' "$(printf '%s' "$arg" | sed 's/["$`\\]/\\&/g')" >> "$out"
        ;;
      *)
        printf ' %s' "$arg" >> "$out"
        ;;
    esac
  done
  printf '\n' >> "$out"
  node dist/cli.js "$@" >> "$out" 2>&1
  echo "exit: $?" >> "$out"
  echo "" >> "$out"
}
echo "# scopedrift 0.1.0 - did your agent's scope quietly get wider?" >> "$out"
echo "# fixtures are synthetic (examples/): example.com + TEST-NET only" >> "$out"
echo "" >> "$out"
run audit examples/scope-clean.json --now 2026-12-17T00:00:00Z
run audit examples/scope-thin.json --now 2026-12-17T00:00:00Z
run diff examples/scope-approved.json examples/scope-current-widened.json
run check examples/scope-clean.json --target https://admin.example.com/api/ --at 2026-12-17T00:00:00Z
run check examples/scope-clean.json --target https://example.com/api/users --at 2026-12-17T00:00:00Z
run check examples/scope-clean.json --target example.com --at 2026-12-17T00:00:00Z
sed -i "s|$PWD/||g" "$out"
wc -l "$out"
