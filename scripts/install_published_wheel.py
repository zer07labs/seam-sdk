#!/usr/bin/env python3
"""Install the PUBLISHED seam-sdk wheel into a venv, the way publish.yml's registry smoke needs it.

`seam-sdk` is asked for in ONE index, `SEAM_INDEX`, and nowhere else. Its dependencies come from
`DEPS_INDEX`. pip treats several indexes as one pool and picks the best version from any of them, so
the two are never given to the same pip call:

  1. resolve `seam-sdk==VERSION` against SEAM_INDEX alone (no dependencies), retrying while the
     registry is still indexing. The resolver's own report must name that index's host and a hash;
  2. download that one wheel, again from SEAM_INDEX alone, and compare the hash;
  3. install the wheel FILE with DEPS_INDEX alone. A file given by path is the only candidate pip
     considers for its name, so a dependency that asks for another seam-sdk is a conflict, not a
     replacement. The report of what was installed is read back to prove it.

pip's own settings (PIP_* variables, pip.conf) are ignored: they could add an index.

Usage: SEAM_INDEX=... DEPS_INDEX=... install_published_wheel.py <venv python> <version>
ATTEMPTS and INTERVAL (seconds) bound the wait. scripts/test_publish_gate.py runs this against two
local indexes with a real pip. Exit 0 only when the wheel from SEAM_INDEX is what is installed.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit

NAME = "seam-sdk"


def refuse(message: str) -> None:
    sys.exit(f"::error::{message}")


def pip(python: str, index: str, *args: str) -> bool:
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("PIP_")}
    # The index goes through the environment, so its credential is not in the process list.
    env.update(PIP_CONFIG_FILE=os.devnull, PIP_INDEX_URL=index)
    return subprocess.run([python, "-m", "pip", *args], env=env).returncode == 0


def entries(report: Path) -> list[dict]:
    """The report's items for seam-sdk, whatever spelling of the name they use."""
    items = json.loads(report.read_text())["install"]
    return [
        i
        for i in items
        if re.sub(r"[-_.]+", "-", i["metadata"]["name"]).lower() == NAME
    ]


def main(python: str, version: str) -> None:
    seam_index, deps_index = os.environ["SEAM_INDEX"], os.environ["DEPS_INDEX"]
    attempts = int(os.environ.get("ATTEMPTS", "10"))
    interval = float(os.environ.get("INTERVAL", "30"))
    wanted = f"{NAME}=={version}"
    one = ("--quiet", "--no-deps", "--only-binary", ":all:")

    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp) / "report.json"
        resolve = (
            "install",
            "--dry-run",
            "--ignore-installed",
            "--report",
            str(report),
        )
        for attempt in range(1, attempts + 1):
            if pip(python, seam_index, *resolve, *one, wanted):
                break
            if attempt == attempts:
                refuse(
                    f"{wanted} never became installable from the registry ({attempts} attempts). The "
                    "upload reported success, so check the registry before announcing the release."
                )
            print(
                f"attempt {attempt}: {wanted} not resolvable yet; waiting {interval:g}s",
                flush=True,
            )
            time.sleep(interval)

        found = entries(report)
        if len(found) != 1 or found[0]["metadata"]["version"] != version:
            refuse(f"the resolver did not answer with exactly one {wanted}")
        info = found[0]["download_info"]
        # Exact host, not a suffix, and without the credential part. An index page may link elsewhere.
        host = urlsplit(info["url"]).netloc.rpartition("@")[2]
        index_host = urlsplit(seam_index).netloc.rpartition("@")[2]
        if host != index_host:
            refuse(
                f"{wanted} would be downloaded from {host!r}, not from {index_host!r}"
            )
        hashes = info.get("archive_info", {}).get("hashes")
        if not hashes:
            refuse(f"the resolver reported no hash for {wanted}")

        wheels = Path(tmp) / "wheels"
        if not pip(python, seam_index, "download", "--dest", str(wheels), *one, wanted):
            refuse(f"{wanted} resolved, but could not be downloaded")
        [wheel] = wheels.iterdir()
        data = wheel.read_bytes()
        if any(hashlib.new(alg, data).hexdigest() != h for alg, h in hashes.items()):
            refuse(f"the downloaded {wheel.name} is not the file the registry named")

        if not pip(
            python,
            deps_index,
            "install",
            "--quiet",
            "--report",
            str(report),
            str(wheel),
        ):
            refuse(f"{wheel.name} does not install with its dependencies")
        installed = entries(report)
        if (
            len(installed) != 1
            or installed[0]["download_info"]["url"] != wheel.as_uri()
        ):
            refuse(f"something other than {wheel.name} was installed as {NAME}")
        print(f"{wanted} installed from {host}, {hashes}")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2])
