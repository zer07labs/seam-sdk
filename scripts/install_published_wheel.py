#!/usr/bin/env python3
"""Fetch the PUBLISHED seam-sdk wheel, and install it, as two commands for publish.yml's registry smoke.

  fetch    asks SEAM_INDEX for `seam-sdk==VERSION` and nothing else (no dependencies), retrying while
           the registry is still indexing. The resolver's own report must name that index's origin,
           and a hash the downloaded file has. It installs nothing: the resolving call is a dry run. This is
           the only command that needs a credential.
  install  installs that wheel FILE, with its dependencies from DEPS_INDEX. A file given by path is the
           only candidate pip considers for its name, so a dependency that asks for another seam-sdk is
           a conflict, not a replacement. The report of what was installed is read back to prove it.

pip treats several indexes as one pool and picks the best version from any of them, so the two are
never given to the same pip call. pip's own settings (PIP_* variables, pip.conf) are ignored: they
could add an index. Only wheels are installed, so no package's build script runs.

Usage: SEAM_INDEX=... install_published_wheel.py fetch <python> <new folder> <version>
       DEPS_INDEX=... install_published_wheel.py install <python of a new venv> <that folder>
ATTEMPTS and INTERVAL (seconds) bound the retries. scripts/test_publish_gate.py runs both against two
local indexes with a real pip.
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
from collections.abc import Callable
from pathlib import Path
from urllib.parse import urlsplit

NAME = "seam-sdk"
PIP_MAY_SEE = (
    *("PATH", "HOME", "TMPDIR", "LANG", "LC_ALL"),
    *("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "SSL_CERT_FILE", "SSL_CERT_DIR"),
)


def refuse(message: str) -> None:
    sys.exit(f"::error::{message}")


def pip(python: str, index: str, *args: str) -> bool:
    # A list of what pip may see, not of what it may not, so no setting of the runner reaches it.
    env = {k: v for k, v in os.environ.items() if k.upper() in PIP_MAY_SEE}
    # The index goes through the environment, so its credential is not in the process list.
    env.update(PIP_CONFIG_FILE=os.devnull, PIP_NO_CACHE_DIR="1", PIP_INDEX_URL=index)
    # Otherwise pip also asks the index for itself.
    env["PIP_DISABLE_PIP_VERSION_CHECK"] = "1"
    return subprocess.run([python, "-m", "pip", *args], env=env).returncode == 0


def entries(report: Path) -> list[dict]:
    """The report's items for seam-sdk, whatever spelling of the name they use."""
    items = json.loads(report.read_text())["install"]
    return [
        i
        for i in items
        if re.sub(r"[-_.]+", "-", i["metadata"]["name"]).lower() == NAME
    ]


def origin(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc.rpartition('@')[2]}"


def named_by_registry(report: Path, index: str) -> dict[str, str]:
    """The hashes the resolver reported for the one seam-sdk it found, on the index's own origin."""
    found = entries(report)
    if len(found) != 1:
        refuse(f"the resolver did not answer with exactly one {NAME}")
    info = found[0]["download_info"]
    # Exact, not a suffix, and without the credential part. An index page may link elsewhere.
    if origin(info["url"]) != origin(index):
        refuse(
            f"the registry's page points to {origin(info['url'])} for {NAME}, not to {origin(index)}"
        )
    hashes = info.get("archive_info", {}).get("hashes")
    if not hashes:
        refuse(f"the resolver reported no hash for {NAME}")
    return hashes


def retry(what: str, once: Callable[[], bool]) -> None:
    attempts = int(os.environ.get("ATTEMPTS", "10"))
    interval = float(os.environ.get("INTERVAL", "30"))
    for attempt in range(1, attempts + 1):
        if once():
            return
        if attempt < attempts:
            print(
                f"attempt {attempt}: {what} failed; waiting {interval:g}s", flush=True
            )
            time.sleep(interval)
    refuse(f"{what} failed {attempts} times")


def fetch(python: str, folder: str, version: str) -> None:
    index, wheels = os.environ["SEAM_INDEX"], Path(folder)
    wheels.mkdir(parents=True)
    one = ("--quiet", "--no-deps", "--only-binary", ":all:", f"{NAME}=={version}")
    hashes: dict[str, str] = {}

    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp) / "report.json"
        resolve = (
            "install",
            "--dry-run",
            "--ignore-installed",
            "--report",
            str(report),
        )

        def once() -> bool:
            if not pip(python, index, *resolve, *one):
                return False
            hashes.clear()
            hashes.update(named_by_registry(report, index))
            return pip(python, index, "download", "--dest", str(wheels), *one)

        retry(f"downloading {NAME}=={version} from the registry", once)

    [wheel] = wheels.iterdir()
    data = wheel.read_bytes()
    if any(hashlib.new(alg, data).hexdigest() != h for alg, h in hashes.items()):
        refuse(f"the downloaded {wheel.name} is not the file the registry named")
    print(f"{wheel.name} fetched from {origin(index)}, {hashes}")


def install(python: str, folder: str) -> None:
    index = os.environ["DEPS_INDEX"]
    [wheel] = Path(folder).absolute().iterdir()

    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp) / "report.json"
        args = (
            "install",
            "--quiet",
            "--only-binary",
            ":all:",
            "--report",
            str(report),
            str(wheel),
        )
        retry(
            f"installing {wheel.name} with its dependencies",
            lambda: pip(python, index, *args),
        )
        installed = entries(report)
    if len(installed) != 1 or installed[0]["download_info"]["url"] != wheel.as_uri():
        refuse(f"something other than {wheel.name} was installed as {NAME}")
    print(f"{wheel.name} installed")


if __name__ == "__main__":
    args = sys.argv[1:]
    if args[:1] == ["fetch"] and len(args) == 4:
        fetch(*args[1:])
    elif args[:1] == ["install"] and len(args) == 3:
        install(*args[1:])
    else:
        sys.exit(__doc__)
