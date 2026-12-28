"""No text or job in this repository gives an installer a second package index.

pip and uv treat several indexes as one pool, so a public package with our name could be chosen instead of
ours. ``seam-sdk`` is fetched from one index into a folder and installed from there (README.md). The check
needs git and nothing else, so CI also runs it in the lane without credentials.
"""

from __future__ import annotations

import pathlib
import re
import subprocess

import pytest

REPO = pathlib.Path(__file__).parents[2]

#: Every way to ADD an index: pip's and uv's option, setting and variable, uv's `--index` and
#: `index` tables, and Poetry's and PDM's sources. `--index-url` REPLACES the one index and is fine.
SECOND_INDEX = re.compile(
    r"extra[-_]index"
    r"|--index(?![-\w])"
    r"|\b(?:uv\.index|poetry\.source|pdm\.source)\s*=\s*\["
    r"|^\s*(?:index|source)\s*=\s*\[\s*\{\s*[\w\"-]+\s*="
    r"|\bUV_INDEX(?!_URL)\b"
    r"|\[\[\s*(tool\.uv\.index|index|tool\.poetry\.source|tool\.pdm\.source)\s*\]\]"
    r"|\bpoetry\s+source\s+add\b",
    re.IGNORECASE,
)
#: Git has an `--index` option of its own.
GIT_COMMAND = re.compile(r"\bgit (?:apply|stash)\b[^&|;]*")
#: This file names what it refuses.
THIS = "python/tests/test_one_package_index.py"
#: The test that proves the release smoke ignores such a setting; only its line for the local server is let through.
SMOKE_TEST = ("scripts/test_publish_gate.py", 'PIP_EXTRA_INDEX_URL="http://127.0.0.1:')


def second_indexes(repo: pathlib.Path) -> list[str]:
    """``path:line`` of every tracked line in ``repo`` that adds a package index."""
    listed = subprocess.run(
        ["git", "-C", str(repo), "ls-files", "-z"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    files = [f for f in listed.split("\0") if f and f != THIS]
    assert files, f"git lists no files in {repo}, so nothing was checked"
    found = []
    for name in files:
        path = repo / name
        if path.is_symlink() or not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        for number, line in enumerate(text.splitlines(), 1):
            if name == SMOKE_TEST[0] and SMOKE_TEST[1] in line:
                continue
            if SECOND_INDEX.search(GIT_COMMAND.sub("", line)):
                found.append(f"{name}:{number}")
    return found


def test_this_repository_adds_no_second_package_index() -> None:
    found = second_indexes(REPO)
    assert not found, (
        "An installer that is given two indexes may take a public package with our name. Fetch seam-sdk "
        "from its one index with --index-url into a folder and install the file, as README.md shows: "
        f"{', '.join(found)}"
    )


@pytest.mark.parametrize(
    ("line", "refused"),
    [
        ("pip install --extra-index-url https://example.invalid/simple seam-sdk", True),
        ("pip install --extra-index-url=https://example.invalid/simple seam-sdk", True),
        ("extra-index-url = https://example.invalid/simple", True),
        ('extra-index-url = ["https://example.invalid/simple"]', True),
        ("PIP_EXTRA_INDEX_URL: https://example.invalid/simple", True),
        ("export UV_EXTRA_INDEX_URL=https://example.invalid/simple", True),
        ("pip config set global.extra-index-url https://example.invalid/simple", True),
        ("uv add seam-sdk --index https://example.invalid/simple", True),
        ("uv add seam-sdk --index=https://example.invalid/simple", True),
        ("UV_INDEX=https://example.invalid/simple uv sync", True),
        ("[[tool.uv.index]]", True),
        ("[[tool.poetry.source]]", True),
        ('index = [{ name = "x", url = "https://example.invalid/simple" }]', True),
        ("poetry source add seam https://example.invalid/simple", True),
        ("pip download seam-sdk --index-url https://example.invalid/simple", False),
        ("PIP_INDEX_URL=https://example.invalid/simple", False),
        ("UV_INDEX_URL=https://example.invalid/simple", False),
        ("git update-index --index-info", False),
        ("git apply --index change.patch", False),
        ("git apply x && uv add y --index https://example.invalid/simple", True),
        ('tool.uv.index = [{ url = "https://example.invalid/simple" }]', True),
        ('source = [{ name = "x", url = "https://example.invalid/simple" }]', True),
        ("tool.uv.index = [", True),
        ("index = [1, 2]", False),
        ('index = [{"a": 1}]', False),
        ("Never give pip both indexes at once: it treats them as one pool.", False),
    ],
)
def test_a_line_that_adds_an_index_is_refused(
    tmp_path: pathlib.Path, line: str, refused: bool
) -> None:
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    (tmp_path / "README.md").write_text(f"# Install\n{line}\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(tmp_path), "add", "-A"], check=True)
    assert second_indexes(tmp_path) == (["README.md:2"] if refused else [])
