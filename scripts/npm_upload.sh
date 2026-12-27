#!/usr/bin/env bash
# Uploads the one tarball in the folder $1 to Cloudsmith. It builds nothing and runs nothing of the package.
# Needs CLOUDSMITH_API_KEY, SHA256 (what the build job checked) and GITHUB_REF_NAME.
# scripts/test_publish_gate.py runs it against a local registry.
set -euo pipefail
if [ -z "$CLOUDSMITH_API_KEY" ]; then
  echo "::error::No Cloudsmith credential (CLOUDSMITH_PUBLISH_API_KEY). Nothing was uploaded."
  exit 1
fi
if [ "$(cd "$1" && sha256sum ./* | sha256sum)" != "$SHA256  -" ]; then
  echo "::error::the tarball is not the file that was checked. Nothing was uploaded."
  exit 1
fi
# npm fills in the variable itself, so the key is in no file.
NPM=/tmp/npmpublish
trap 'rm -rf "$NPM"' EXIT
mkdir "$NPM"
cat > "$NPM/npmrc" <<'NPMRC'
@zer07labs:registry=https://npm.cloudsmith.io/zer07labs/internal/
//npm.cloudsmith.io/zer07labs/internal/:_authToken=${CLOUDSMITH_API_KEY}
NPMRC
export NPM_CONFIG_USERCONFIG="$NPM/npmrc" NPM_CONFIG_CACHE="$NPM/cache" NPM_CONFIG_UPDATE_NOTIFIER=false
cd "$NPM"
# A pre-release (0.87.0-rc.1, contract/bsr-label) goes out under dist-tag `next`, never `latest`:
# a bare install must not resolve an rc. version-check holds the tag to the package's version.
case "$GITHUB_REF_NAME" in
  *-*) npm publish --ignore-scripts --tag next "$1"/*.tgz ;;
  *)   npm publish --ignore-scripts "$1"/*.tgz ;;
esac
