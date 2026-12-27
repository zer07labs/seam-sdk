#!/usr/bin/env bash
# `git push` for a job whose checkout holds no token. Only the step that pushes gets one, as PUSH_TOKEN.
#
# git asks for it through a credential helper that reads the environment, so the token is in no file and
# on no command line. The address is this repository's, whatever the checkout calls `origin`; hooks are
# off, and git is the system's, whatever an earlier step put on PATH.
#
# Usage: PUSH_TOKEN=... scripts/git_push.sh [--option ...] <ref>...
# scripts/test_release_refire_gate.py pushes with it to a server that takes no other token.
set -euo pipefail
: "${PUSH_TOKEN:?git_push.sh needs PUSH_TOKEN}"
OPTIONS=()
while [ $# -gt 0 ] && [ "${1#-}" != "$1" ]; do OPTIONS+=("$1"); shift; done
[ $# -gt 0 ] || { echo "::error::git_push.sh: nothing to push" >&2; exit 2; }
# shellcheck disable=SC2016 # git runs the helper, and it reads the variable then
HELPER='!f() { [ "$1" = get ] && printf "username=x-access-token\npassword=%s\n" "$PUSH_TOKEN"; }; f'
PATH=/usr/bin:/bin GIT_TERMINAL_PROMPT=0 exec git -c core.hooksPath=/dev/null \
  -c credential.helper= -c credential.helper="$HELPER" \
  push ${OPTIONS[@]+"${OPTIONS[@]}"} "$GITHUB_SERVER_URL/$GITHUB_REPOSITORY.git" "$@"
