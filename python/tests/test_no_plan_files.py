"""Plans, decision logs and progress logs do not belong in this repository.

This repository is public. What a user of the packages needs is written in the docs; working notes are
kept elsewhere. The check needs git and nothing else, so CI also runs it in the lane without credentials.
"""

from __future__ import annotations

import pathlib
import re
import subprocess

import pytest

REPO = pathlib.Path(__file__).parents[2]

PLAN = re.compile(
    r"^((docs/)?(external-)?plans(-archive)?/|docs/exec-plans/|docs/history/)"
    r"|(^|/)(PROGRESS|ASSUMPTIONS|DEFERRED|CHARTER|HANDOFF[^/]*|DECISIONS)\.md$"
)
SKIP = re.compile(r"(^|/)(node_modules|target|\.git|\.next|\.venv)/")


def plan_files(repo: pathlib.Path) -> list[str]:
    """The tracked files of `repo` that are plans or working logs."""
    listed = subprocess.run(
        ["git", "-C", str(repo), "ls-files", "-z"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    files = [f for f in listed.split("\0") if f]
    assert files, f"git lists no files in {repo}, so nothing was checked"
    return [f for f in files if PLAN.search(f) and not SKIP.search(f)]


def test_this_repository_holds_no_plan_files() -> None:
    found = plan_files(REPO)
    assert not found, (
        "This is a public repository: plans, decision logs and progress logs are not kept here. "
        "Remove these files, and put what a user of the packages needs into README.md, docs/ or "
        f"CHANGELOG.md: {', '.join(found)}"
    )


@pytest.mark.parametrize(
    ("path", "refused"),
    [
        ("plans/new-feature.md", True),
        ("plans/archive/data.json", True),
        ("docs/plans/new-feature.md", True),
        ("docs/history/old.md", True),
        ("DECISIONS.md", True),
        ("verify/DECISIONS.md", True),
        ("PROGRESS.md", True),
        ("ASSUMPTIONS.md", True),
        ("DEFERRED.md", True),
        ("HANDOFF-release.md", True),
        ("docs/ci-cost.md", False),
        ("CHANGELOG.md", False),
        ("ts/src/plans.ts", False),
        ("ts/node_modules/x/DECISIONS.md", False),
    ],
)
def test_a_new_plan_file_is_refused(
    tmp_path: pathlib.Path, path: str, refused: bool
) -> None:
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    for name in ("README.md", path):
        target = tmp_path / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("x\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(tmp_path), "add", "-A", "-f"], check=True)
    assert plan_files(tmp_path) == ([path] if refused else [])
