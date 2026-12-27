#!/usr/bin/env bash
# For a check that needs a key: HAVE says whether the job was given it, ON_MAIN whether this is main or a
# release branch of this repository, which always have it. Without the key the check is left out on a
# pull request or in a fork, and says so. On main it fails, so that it cannot stop without a word; on a
# release branch too, because the tags follow that run and main's own run comes after them.
# scripts/test_token_scope_gate.py runs it.
set -euo pipefail
if [ "$HAVE" = true ]; then
  echo "have=true" >> "$GITHUB_OUTPUT"
elif [ "$HAVE" = false ] && [ "$ON_MAIN" = false ]; then
  echo "::notice::this check needs a key that this run does not have. It runs on main."
  echo "have=false" >> "$GITHUB_OUTPUT"
else
  echo "::error::this check did not run: this branch has no key for it. Check the job's secrets and environment."
  exit 1
fi
