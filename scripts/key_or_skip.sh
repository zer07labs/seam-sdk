#!/usr/bin/env bash
# For a check that needs a key: HAVE says whether the job was given it, ON_MAIN whether this is main.
# Without the key the check is left out on a pull request or a release branch, and says so. On main it
# fails: main always has the key, so a check that stops running there must not look like a pass.
# scripts/test_token_scope_gate.py runs it.
set -euo pipefail
if [ "$HAVE" = true ]; then
  echo "have=true" >> "$GITHUB_OUTPUT"
elif [ "$HAVE" = false ] && [ "$ON_MAIN" = false ]; then
  echo "::notice::this check needs a key that this run does not have. It runs on main."
  echo "have=false" >> "$GITHUB_OUTPUT"
else
  echo "::error::this check did not run: main has no key for it. Check the job's secrets and environment."
  exit 1
fi
