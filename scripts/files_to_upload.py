#!/usr/bin/env python3
"""Which of the built Python files still have to be uploaded, so that a second run can finish a first one.

A release is two files, and an upload can stop between them. A file that Cloudsmith already has with the
same SHA-256 is left out. One that it has with other content is a refusal: a published file never changes.

Usage: CLOUDSMITH_API_KEY=... files_to_upload.py DIR
Writes `files=...` (paths, separated by spaces; empty if all are there) to $GITHUB_OUTPUT. No clear answer
is a refusal. scripts/test_publish_gate.py runs it against a server that asks for the key.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

API = "https://api.cloudsmith.io/v1/packages/zer07labs/internal/"
NAME = re.compile(r"seam_sdk-([0-9][0-9a-z.]*)(-py3-none-any\.whl|\.tar\.gz)")
PAGE = 100


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """The key goes to this one address."""

    def redirect_request(self, *args: object) -> None:
        return None


def uploaded(version: str, key: str) -> dict[str, list[str | None]]:
    """The files Cloudsmith has of this version, each with the SHA-256 of every copy."""
    query = f"name:^seam-sdk$ AND version:^{version}$ AND format:python"
    base = os.environ.get("PACKAGES_API", API)
    url = f"{base}?{urllib.parse.urlencode({'query': query, 'page_size': PAGE})}"
    request = urllib.request.Request(url, headers={"X-Api-Key": key})
    with urllib.request.build_opener(_NoRedirect).open(request, timeout=30) as answer:
        rows = json.loads(answer.read())
    if not isinstance(rows, list) or len(rows) >= PAGE:
        raise ValueError("not a list, or more than one page")
    there: dict[str, list[str | None]] = {}
    for row in rows:
        there.setdefault(row["filename"], []).append(row["checksum_sha256"])
    return there


def ask(version: str, key: str) -> dict[str, list[str | None]]:
    attempts, interval = int(os.environ.get("ATTEMPTS", "3")), float(os.environ.get("INTERVAL", "10"))
    for attempt in range(1, attempts + 1):
        try:
            return uploaded(version, key)
        except urllib.error.HTTPError as e:
            said = f"HTTP {e.code}"
            if e.code in (401, 403):
                break
        except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError) as e:
            said = type(e).__name__
        if attempt < attempts:
            time.sleep(interval)
    raise SystemExit(f"::error::Cloudsmith did not say which files it has ({said}). Nothing was uploaded.")


def main(argv: list[str]) -> int:
    [folder] = argv
    key = os.environ.get("CLOUDSMITH_API_KEY", "").strip()
    key = key or os.environ.get("CARGO_REGISTRIES_ZER07LABS_TOKEN", "").removeprefix("Bearer ").strip()
    if not key:
        raise SystemExit("::error::no key to ask Cloudsmith with (CLOUDSMITH_API_KEY). Nothing was uploaded.")
    files = sorted(Path(folder).iterdir())
    names = [NAME.fullmatch(f.name) for f in files]
    versions = {m[1] for m in names if m}
    if None in names or len(files) != 2 or len(versions) != 1:
        raise SystemExit(f"::error::not one wheel and one sdist: {[f.name for f in files]}. Nothing was uploaded.")
    there = ask(versions.pop(), key)
    left = []
    for f in files:
        copies = there.get(f.name)
        if copies is None:
            left.append(str(f))
        elif set(copies) == {hashlib.sha256(f.read_bytes()).hexdigest()}:
            print(f"{f.name} is already in Cloudsmith, the same file")
        elif None in copies:
            raise SystemExit(f"::error::Cloudsmith is still reading {f.name}. Run this job again in a few minutes.")
        else:
            raise SystemExit(
                f"::error::Cloudsmith has another {f.name}. Nothing was uploaded. \"Re-run all jobs\" builds the "
                "files anew, only \"Re-run failed jobs\" keeps them. This version cannot be finished now: release a new one."
            )
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
        out.write(f"files={' '.join(left)}\n")
    print(f"to upload: {[Path(f).name for f in left]}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
