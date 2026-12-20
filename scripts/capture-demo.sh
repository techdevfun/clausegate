#!/usr/bin/env bash
# Capture a real transcript from live CLI runs against the synthetic
# examples in examples/. Never hand-edit the output.
set -u
cd "$(dirname "$0")/.."
npm run build >/dev/null
out="demo/transcript.txt"
: > "$out"
run() {
  printf '$ node dist/cli.js' >> "$out"
  for arg in "$@"; do printf ' %s' "$arg" >> "$out"; done
  printf '\n' >> "$out"
  node dist/cli.js "$@" >> "$out" 2>&1
  echo "exit: $?" >> "$out"
  echo "" >> "$out"
}
echo "# clausegate 0.1.0 - your dependency says MIT. The text may not." >> "$out"
echo "# fixtures are synthetic (examples/): fictional parties, no real license copied" >> "$out"
echo "" >> "$out"
run scan examples/excluded-party --party Northwind
run scan examples/mismatch
run scan examples/clean
wc -l "$out"
