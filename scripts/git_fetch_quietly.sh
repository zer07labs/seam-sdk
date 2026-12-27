#!/usr/bin/env bash
# Get one commit of another repository into a new folder and print nothing about it: this log is public.
# git asks for FETCH_TOKEN through a helper that reads the environment, so the token is in no file.
#
# Usage: FETCH_TOKEN=... scripts/git_fetch_quietly.sh <owner/repo> <ref> <folder>
set -euo pipefail
: "${FETCH_TOKEN:?git_fetch_quietly.sh needs FETCH_TOKEN}"
# shellcheck disable=SC2016 # git runs the helper, and it reads the variable then
HELPER='!f() { [ "$1" = get ] && printf "username=x-access-token\npassword=%s\n" "$FETCH_TOKEN"; }; f'
if ! { git init -q "$3" && GIT_TERMINAL_PROMPT=0 git -C "$3" -c credential.helper= -c credential.helper="$HELPER" \
         fetch -q --no-tags --depth=1 "$GITHUB_SERVER_URL/$1" "$2" && git -C "$3" checkout -q --detach FETCH_HEAD
     } > /dev/null 2>&1; then
  echo "::error::could not get the pinned commit. Is the ref right, and may the token read that repository?"
  exit 1
fi
