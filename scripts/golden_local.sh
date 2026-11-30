#!/usr/bin/env bash
# Seam golden byte-identity gate, layer 1 (the hub's golden-gate.yml runs layer 2, across repos). CI job golden-local.
#
# Runs the hub's command on the vendored slice (contract/golden-manifest.json, a byte copy of the hub's
# contract/slices/seam-sdk.json), then fails closed where golden_gate.py alone would pass: it requires one
# `PASS group=<g> repo=seam-sdk path=<p>` line for every copy the slice lists for seam-sdk. An empty slice (no
# groups yet) passes with the hub's note; once a group is pinned, a copy that is missing, wrong or unchecked is red.
# GOLDEN_MANIFEST overrides the slice path (self-test, contract/README.md).
set -euo pipefail
cd "$(dirname "$0")/.."
manifest=${GOLDEN_MANIFEST:-contract/golden-manifest.json}
if [[ ! -f "$manifest" ]]; then
  echo "FAIL: $manifest is missing (the vendored slice; never a skip)" >&2
  exit 1
fi
set +e
out=$(python3 contract/scripts/golden_gate.py local --repo seam-sdk --root . --manifest "$manifest")
rc=$?
set -e
echo "$out"
if [[ $rc -ne 0 ]]; then
  exit "$rc"
fi
OUT="$out" python3 - "$manifest" <<'PY'
import json, os, sys
d = json.load(open(sys.argv[1]))
seen = set(os.environ["OUT"].splitlines())
missing = [
    f"PASS group={g['name']} repo=seam-sdk path={p}"
    for g in d["groups"]
    for p in g.get("copies", {}).get("seam-sdk", [])
    if f"PASS group={g['name']} repo=seam-sdk path={p}" not in seen
]
for m in missing:
    print(f"FAIL: no line '{m}'", file=sys.stderr)
sys.exit(1 if missing else 0)
PY
