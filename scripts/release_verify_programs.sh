#!/usr/bin/env bash
# Put the seam-verify programs in DIR on the release page of TAG: release_verify_programs.sh TAG DIR
#
# The page stays a draft until every file is on it. A file that is there already must have the same bytes:
# it is never replaced. Needs GH_TOKEN with contents:write, and GITHUB_REPOSITORY.
set -euo pipefail
TAG="$1" DIR="$2"

if [ -z "${GH_TOKEN:-}" ]; then
  echo "::error::No token to publish with (GH_TOKEN is empty). Nothing was uploaded."
  exit 1
fi

shopt -s nullglob
FILES=("$DIR"/*)
if [ "${#FILES[@]}" -eq 0 ]; then
  echo "::error::No files in $DIR. Nothing was uploaded."
  exit 1
fi
(cd "$DIR" && for SUM in *.sha256; do sha256sum -c "$SUM"; done)

# A list, not a lookup of one: a lookup fails the same way for "not there" and for "no answer".
RELEASES="$(gh release list -R "$GITHUB_REPOSITORY" --limit 1000 --json tagName --jq '.[].tagName')"
if ! grep -qxF -- "$TAG" <<< "$RELEASES"; then
  gh release create "$TAG" -R "$GITHUB_REPOSITORY" --verify-tag --draft --latest=false --title "seam-verify ${TAG#verify/}" \
    --notes "The independent verifier as a ready program. How to download, compare and run it: [verify/README.md](https://github.com/$GITHUB_REPOSITORY/blob/$TAG/verify/README.md)."
fi

# Compare everything first, so that a difference stops the run before the first upload.
THERE="$(gh release view "$TAG" -R "$GITHUB_REPOSITORY" --json assets --jq '.assets[].name')"
OLD="$(mktemp -d)"
NEW=()
for FILE in "${FILES[@]}"; do
  NAME="$(basename "$FILE")"
  if ! grep -qxF -- "$NAME" <<< "$THERE"; then
    NEW+=("$FILE")
    continue
  fi
  gh release download "$TAG" -R "$GITHUB_REPOSITORY" --pattern "$NAME" --dir "$OLD"
  if ! cmp "$FILE" "$OLD/$NAME"; then
    echo "::error::$NAME is on the release page already, with other bytes. Nothing was uploaded. Raise the version in verify/Cargo.toml and make a new tag."
    exit 1
  fi
done

if [ "${#NEW[@]}" -gt 0 ]; then
  gh release upload "$TAG" -R "$GITHUB_REPOSITORY" "${NEW[@]}"
fi
gh release edit "$TAG" -R "$GITHUB_REPOSITORY" --draft=false
