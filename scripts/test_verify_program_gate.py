"""The seam-verify programs: no upload without a token, and never other bytes under a name that is there.

Runs the real script against a stubbed `gh`.

Run: `python -m pytest scripts/test_verify_program_gate.py -q`
"""

from __future__ import annotations

import hashlib
import os
import subprocess
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[1]
TAG, NAME = "verify/v1.2.3", "seam-verify-linux-x86_64"

#: PAGE is the release page: a folder that exists once the release does.
GH = """#!/usr/bin/env bash
set -eu
echo "$2" >> "$CALLS"
case "$2" in
  list) if [ -d "$PAGE" ]; then echo "verify/v1.2.3"; fi ;;
  create) mkdir "$PAGE" ;;
  view) ls "$PAGE" ;;
  download) cp "$PAGE/$7" "$9" ;;
  upload) shift 5; for f in "$@"; do [ ! -e "$PAGE/$(basename "$f")" ]; cp "$f" "$PAGE"; done ;;
  edit) ;;
  *) exit 9 ;;
esac
"""


def _publish(tmp: Path, token: str | None = "t", content: bytes = b"program") -> tuple[int, str, list[str]]:
    for folder in ("bin", "programs"):
        (tmp / folder).mkdir(exist_ok=True)
    (tmp / "bin/gh").write_text(GH)
    (tmp / "bin/gh").chmod(0o755)
    (tmp / "programs" / NAME).write_bytes(content)
    (tmp / "programs" / f"{NAME}.sha256").write_text(f"{hashlib.sha256(content).hexdigest()}  {NAME}\n")
    (tmp / "calls").write_text("")
    env = {
        "PATH": f"{tmp / 'bin'}:{os.environ['PATH']}",
        "GITHUB_REPOSITORY": "o/r",
        "PAGE": str(tmp / "page"),
        "CALLS": str(tmp / "calls"),
    }
    if token is not None:
        env["GH_TOKEN"] = token
    r = subprocess.run(
        [REPO / "scripts/release_verify_programs.sh", TAG, tmp / "programs"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    return r.returncode, r.stdout + r.stderr, (tmp / "calls").read_text().split()


@pytest.mark.parametrize("token", ["", None])
def test_an_empty_token_stops_before_anything_is_uploaded(tmp_path: Path, token: str | None) -> None:
    code, output, calls = _publish(tmp_path, token)
    assert (code, calls) == (1, []), output
    assert "::error::No token to publish with" in output


def test_a_file_that_is_there_is_never_replaced(tmp_path: Path) -> None:
    code, output, calls = _publish(tmp_path)
    assert (code, calls) == (0, ["list", "create", "view", "upload", "edit"]), output
    page = tmp_path / "page"
    assert (page / NAME).read_bytes() == b"program" and (page / f"{NAME}.sha256").exists()

    code, output, calls = _publish(tmp_path)  # the same bytes again: nothing to do
    assert code == 0 and "upload" not in calls and "create" not in calls, output

    code, output, calls = _publish(tmp_path, content=b"other")
    assert code == 1 and "with other bytes" in output and "upload" not in calls and "edit" not in calls
    assert (page / NAME).read_bytes() == b"program"


def test_only_the_upload_may_write_and_only_after_the_programs_were_tried() -> None:
    whole = yaml.safe_load((REPO / ".github/workflows/verify-program.yml").read_text())
    jobs = whole["jobs"]
    assert whole["permissions"] == {"contents": "read"}
    assert {job: spec["permissions"] for job, spec in jobs.items() if "permissions" in spec} == {
        "release": {"contents": "write", "checks": "read"}
    }
    assert "secrets." not in str(whole)
    assert jobs["release"]["if"] == "github.event_name == 'push'"
    needs = {job: spec.get("needs") for job, spec in jobs.items()}
    assert needs == {"build": None, "try-built": ["build"], "release": ["try-built"], "try-released": ["release"]}
