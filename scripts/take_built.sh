#!/usr/bin/env bash
# Takes the files a build step left in its /out folder (scripts/in_container.sh) into the new folder $1.
# $2... are their names. There must be exactly these, each a regular file of at most 5 MB.
# Writes sha256=..., the hash over names and contents that the upload compares, to $GITHUB_OUTPUT.
set -euo pipefail
TO="$1"; shift
OUT="$RUNNER_TEMP/out"
refuse() { echo "::error::$1 Nothing was handed over."; exit 1; }
[ "$(find "$OUT" -mindepth 1 | wc -l)" -eq "$#" ] || refuse "The build left something other than: $*."
mkdir "$TO"
for NAME in "$@"; do
  FILE="$OUT/$NAME"
  if [ -L "$FILE" ] || [ ! -f "$FILE" ]; then refuse "The build left no regular file $NAME."; fi
  [ "$(wc -c < "$FILE")" -le 5000000 ] || refuse "$NAME is larger than 5 MB."
  cat "$FILE" > "$TO/$NAME"
done
cd "$TO"
SHA="$(sha256sum ./* | sha256sum)"
echo "sha256=${SHA%% *}" >> "$GITHUB_OUTPUT"
echo "handed over: $*"
