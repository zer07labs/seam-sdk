#!/usr/bin/env python3
"""The runtime's crate of this version must be in Cloudsmith before the SDK takes the version.

A tag says that a release was started; the crate says that it arrived. `seamd` stands for all of them,
because it is published only after everything it depends on. This reads the same index that cargo reads.

Usage: CLOUDSMITH_API_KEY=... check_runtime_crate.py X.Y.Z
Exit 0 only if the index lists that version and it is not yanked. A version that is not there yet is
waited for (ATTEMPTS times, INTERVAL seconds apart). No answer is a refusal.
scripts/test_runtime_crate_gate.py runs it against an index that asks for the key.
"""

from __future__ import annotations

import http.client
import json
import os
import sys
import time
import urllib.error
import urllib.request

CRATE = "seamd"
INDEX = "https://cargo.cloudsmith.io/zer07labs/internal"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """The key goes to the index and to no address it might name."""

    def redirect_request(self, *args: object) -> None:
        return None


def look(url: str, key: str, version: str) -> str:
    """`there`, `yanked`, `absent`, `refused` (the key), or `no answer (...)`."""
    request = urllib.request.Request(url, headers={"X-Api-Key": key})
    try:
        with urllib.request.build_opener(_NoRedirect).open(request, timeout=30) as answer:
            rows = [json.loads(line) for line in answer.read().decode().splitlines() if line.strip()]
        found = [row["yanked"] for row in rows if row["vers"] == version]
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return "absent"
        return "refused" if e.code in (401, 403) else f"no answer (HTTP {e.code})"
    except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError) as e:
        return f"no answer ({type(e).__name__})"
    if not found:
        return "absent"
    return "there" if found == [False] else "yanked"


def main(argv: list[str]) -> int:
    [version] = argv
    key = os.environ.get("CLOUDSMITH_API_KEY", "").strip()
    if not key:
        print("::error::no key to ask Cloudsmith with (CLOUDSMITH_API_KEY). No answer, no release.")
        return 1
    attempts, interval = int(os.environ.get("ATTEMPTS", "10")), float(os.environ.get("INTERVAL", "30"))
    base = os.environ.get("CRATE_INDEX", INDEX)
    url = f"{base}/{CRATE[:2]}/{CRATE[2:4]}/{CRATE}"
    said = ""
    for attempt in range(1, attempts + 1):
        said = look(url, key, version)
        if said == "there":
            print(f"Cloudsmith has {CRATE} {version}")
            return 0
        if said in ("yanked", "refused"):
            break
        if attempt < attempts:
            print(f"attempt {attempt}/{attempts}: {CRATE} {version}: {said}; waiting {interval:g}s")
            time.sleep(interval)
    why = {
        "absent": f"Cloudsmith has no {CRATE} {version}. The runtime's publish run has to finish first, "
        "or the key cannot read that registry.",
        "yanked": f"{CRATE} {version} was withdrawn in Cloudsmith.",
        "refused": "Cloudsmith did not accept the key (CLOUDSMITH_API_KEY).",
    }.get(said, f"could not ask Cloudsmith for {CRATE} {version}: {said}.")
    print(f"::error::{why} Nothing was written.")
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
