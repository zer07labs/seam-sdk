#!/usr/bin/env bash
# Installs buf for the steps that follow: one version, compared with its SHA-256 before it can run.
# A new version: take the hash of buf-Linux-x86_64 from that release's sha256.txt.
set -euo pipefail
VERSION=1.50.0
SHA256=154ea883ce098eac4fa106ff9ee4e4964bb97f809dd8ec9c34a432b466ce1494
DIR="$RUNNER_TEMP/buf"
mkdir -p "$DIR"
curl -sSfL --proto '=https' --retry 5 --retry-all-errors --max-time 120 -o "$DIR/download" \
  "https://github.com/bufbuild/buf/releases/download/v$VERSION/buf-Linux-x86_64"
if [ "$(sha256sum < "$DIR/download")" != "$SHA256  -" ]; then
  rm -f "$DIR/download"
  echo "::error::the download of buf $VERSION is not the expected file."
  exit 1
fi
chmod +x "$DIR/download"
mv "$DIR/download" "$DIR/buf"
echo "$DIR" >> "$GITHUB_PATH"
echo "buf $VERSION installed"
