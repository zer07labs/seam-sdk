#!/usr/bin/env bash
# Runs one step of a build job in a container, as the step's shell: `shell: bash scripts/in_container.sh node {0}`.
# The container sees a fresh copy of the checkout without .git, the step's script, and the folder /out, from
# which scripts/take_built.sh takes the finished files. Of the runner's variables it gets none.
# scripts/test_publish_gate.py holds the list of what it is given.
set -euo pipefail
case "$1" in
  node) IMAGE=node:20-slim@sha256:2cf067cfed83d5ea958367df9f966191a942351a2df77d6f0193e162b5febfc0 ;;
  python) IMAGE=python:3.11-slim@sha256:460ebf263e489b10d56154d7e3f4380623a3dbbb28c1c71d49a0a9766864801d ;;
  *) echo "::error::no image for $1"; exit 1 ;;
esac
ROOT="$(cd "$(dirname "$0")/.." && pwd -P)"
HERE="$(pwd -P)"
OUT="$RUNNER_TEMP/out"
mkdir -p "$OUT"
COPY="$(mktemp -d "$RUNNER_TEMP/copy.XXXXXX")"
tar -C "$ROOT" --exclude=./.git -cf - . | tar -xf - -C "$COPY"
# The commit's time, so that a second build of it can give the same files.
EPOCH="$(git -C "$ROOT" log -1 --format=%ct)"
exec docker run --rm --user "$(id -u):$(id -g)" --cap-drop ALL --security-opt no-new-privileges \
  -v "$COPY:/work" -v "$OUT:/out" -v "$2:/step.sh:ro" -w "/work${HERE#"$ROOT"}" \
  -e HOME=/tmp -e CI=true -e GITHUB_WORKSPACE=/work -e "SOURCE_DATE_EPOCH=$EPOCH" \
  "$IMAGE" bash -e /step.sh
