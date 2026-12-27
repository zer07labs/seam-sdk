#!/usr/bin/env bash
# A release only goes forward: refuse a version below main's, or one this repository has tagged.
#
# main at the SAME version with no tag is allowed. That is a re-run after the release commit reached
# main and before the tags were pushed.
#
# Usage: scripts/check_release_is_new.sh 0.8.0     (in a checkout whose `origin` is this repository)
# scripts/test_release_refire_gate.py runs it as part of the release job.
set -euo pipefail

VER="${1:?usage: check_release_is_new.sh <version>}"

git fetch -q origin main
MAIN="$(git show FETCH_HEAD:ts/package.json | python3 -c 'import json, sys; print(json.load(sys.stdin)["version"])')"
python3 - "$VER" "$MAIN" <<'PY'
import re
import sys

for v in sys.argv[1:]:
    if not re.fullmatch(r"\d+\.\d+\.\d+", v, re.ASCII):
        sys.exit("::error::cannot compare versions: one of them is not X.Y.Z. Refusing to release.")
asked, main = ([int(n) for n in v.split(".")] for v in sys.argv[1:])
if asked < main:
    sys.exit(f"::error::main is already at {sys.argv[2]}, so {sys.argv[1]} would go backwards. Refusing to release.")
PY

TAGS="$(git ls-remote --tags origin "refs/tags/v$VER" "refs/tags/go/v$VER")"
if [ -n "$TAGS" ]; then
    echo "::error::seam-sdk $VER is already tagged. A version is released once; nothing was written." >&2
    exit 1
fi
echo "seam-sdk $VER is new (main is at $MAIN)"
