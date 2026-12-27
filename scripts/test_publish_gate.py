"""`publish.yml`'s CI gate races the CI it is checking, so patience is part of its correctness.

The release step pushes the commit and the tag seconds apart. The commit push starts `ci.yml`; the
tag push starts `publish.yml`. So when the gate asks "is `ci-ok` green for this commit?", the honest
answer is often "no check run exists yet" — not because CI failed, but because it has not registered.

Read once and that reads as absent, which the gate refuses. It is refusing the right way for the
wrong reason. v0.7.47 hit exactly this: publish fired at 03:24:39Z, `ci-ok` appeared at 03:25:26Z,
and the release lost by 47 seconds and needed a hand re-run.

The fix is a bounded wait, and the thing worth testing is that waiting did not soften anything:

  * absent / pending / API failure  → transient, keep waiting
  * settled non-success            → refuse IMMEDIATELY, do not wait out the ceiling
  * ceiling exhausted              → refuse; a timeout is not a pass

These run the real script out of the workflow against a stubbed `gh`, because a gate whose logic is
only read and never executed is how the ordering bug in `release-on-runtime.yml` survived a day.

Run: `python -m pytest scripts/test_publish_gate.py -q`
"""

from __future__ import annotations

import base64
import contextlib
import functools
import hashlib
import http.server
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import threading
import zipfile
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest
import yaml

REPO = Path(__file__).resolve().parents[1]
PUBLISH = REPO / ".github" / "workflows" / "publish.yml"
SHA = "860db039ae97d4e52cef956a4959c349b444e468"


def _gate_script() -> str:
    job = yaml.safe_load(PUBLISH.read_text())["jobs"]["ci-green"]
    step = next(s for s in job["steps"] if "resolve ci-ok" in str(s.get("name", "")))
    return step["run"]


def _run(responses: list[str | None], tmp_path: Path) -> subprocess.CompletedProcess:
    """Execute the gate with `gh` returning `responses[i]` on call i (None == API failure).

    The final response repeats forever, so a test can say "absent, then green" or "absent always"
    without enumerating forty entries. `sleep` is stubbed to a no-op so the ceiling is exercised in
    milliseconds rather than twenty minutes.
    """
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()

    calls = tmp_path / "calls"
    calls.write_text("0")

    payloads = tmp_path / "payloads"
    payloads.mkdir()
    for i, r in enumerate(responses):
        (payloads / str(i)).write_text("" if r is None else r)
        (payloads / f"{i}.fail").write_text("1" if r is None else "0")

    (bin_dir / "gh").write_text(
        textwrap.dedent(f"""\
        #!/usr/bin/env bash
        n=$(cat {calls})
        echo $((n + 1)) > {calls}
        last={len(responses) - 1}
        [ "$n" -gt "$last" ] && n=$last
        if [ "$(cat {payloads}/$n.fail)" = "1" ]; then exit 1; fi
        cat {payloads}/$n
        """)
    )
    (bin_dir / "sleep").write_text("#!/usr/bin/env bash\nexit 0\n")
    for f in ("gh", "sleep"):
        (bin_dir / f).chmod(0o755)

    proc = subprocess.run(
        ["bash", "-c", _gate_script()],
        env={
            "GH_TOKEN": "stub",
            "REPO": "zer07labs/seam-sdk",
            "SHA": SHA,
            "PATH": f"{bin_dir}:/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin",
        },
        capture_output=True,
        text=True,
        check=False,  # a non-zero exit IS the thing under test
    )
    proc.gh_calls = int(calls.read_text())  # type: ignore[attr-defined]
    return proc


def test_green_on_the_first_look_publishes(tmp_path: Path) -> None:
    p = _run(["success"], tmp_path)
    assert p.returncode == 0, p.stdout + p.stderr
    assert "CI is green" in p.stdout


def test_two_ci_ok_runs_both_green_publishes(tmp_path: Path) -> None:
    """A commit that was also a PR head carries one ci-ok per check suite; all must pass."""
    p = _run(["success\nsuccess"], tmp_path)
    assert p.returncode == 0, p.stdout + p.stderr
    assert "2 ci-ok run(s)" in p.stdout


def test_absent_then_green_publishes(tmp_path: Path) -> None:
    """The v0.7.47 regression: CI had not registered yet, and the gate refused for it."""
    p = _run(["", "", "success"], tmp_path)
    assert p.returncode == 0, p.stdout + p.stderr
    assert "not registered yet" in p.stdout, "should have reported why it was waiting"


def test_pending_then_green_publishes(tmp_path: Path) -> None:
    p = _run(["pending", "success"], tmp_path)
    assert p.returncode == 0, p.stdout + p.stderr
    assert "still running" in p.stdout


def test_api_failure_then_green_publishes(tmp_path: Path) -> None:
    """A transient outage must not read as a verdict in either direction."""
    p = _run([None, "success"], tmp_path)
    assert p.returncode == 0, p.stdout + p.stderr
    assert "API call failed" in p.stdout


@pytest.mark.parametrize("verdict", ["failure", "cancelled", "timed_out", "neutral"])
def test_a_settled_non_success_refuses_immediately(
    verdict: str, tmp_path: Path
) -> None:
    """Waiting cannot turn a red run green — refusing late would only delay the same answer."""
    p = _run([verdict], tmp_path)
    assert p.returncode == 1, p.stdout + p.stderr
    assert "not success" in (p.stdout + p.stderr)
    assert p.gh_calls == 1, (  # type: ignore[attr-defined]
        f"refused after {p.gh_calls} API calls — a settled verdict must not burn the ceiling"  # type: ignore[attr-defined]
    )


def test_one_green_does_not_mask_one_red(tmp_path: Path) -> None:
    p = _run(["success\nfailure"], tmp_path)
    assert p.returncode == 1, p.stdout + p.stderr
    assert "does not cancel a red one" in (p.stdout + p.stderr)


def test_never_registering_times_out_into_a_refusal(tmp_path: Path) -> None:
    """Fail-closed is the property the wait must not have softened."""
    p = _run([""], tmp_path)
    assert p.returncode == 1, p.stdout + p.stderr
    assert "Timed out" in (p.stdout + p.stderr)
    assert "not a pass" in (p.stdout + p.stderr)


def test_forever_pending_times_out_into_a_refusal(tmp_path: Path) -> None:
    p = _run(["pending"], tmp_path)
    assert p.returncode == 1, p.stdout + p.stderr
    assert "Timed out" in (p.stdout + p.stderr)


def test_the_gate_actually_waits_rather_than_asking_once(tmp_path: Path) -> None:
    """Guards the guard: if the loop is ever removed, every test above still passes on its first
    look. Only the call count distinguishes 'patient' from 'lucky'."""
    p = _run([""], tmp_path)
    assert p.gh_calls > 1, (  # type: ignore[attr-defined]
        f"the gate asked {p.gh_calls} time(s) before giving up — it is not waiting at all, which "  # type: ignore[attr-defined]
        "is the v0.7.47 failure"
    )


# ══════════════════════════════════════════════════════════════════════════════════════════
# The publish-time floor guard, and the tag-ancestry guard.
#
# v0.7.43 declared `protobuf>=7.35.1,<8` over 7.36.0 gencode and shipped it. Its CI was RED
# on that exact test (all three runs at ff0139a), and `ci-green` closes the path it took.
# What these guards close is the OTHER path: `ci.yml` runs the floor tests against the stubs
# generated in ITS run, so a genuinely green CI proves nothing about the shipped wheel.
# `publish.yml` regenerates from scratch against buf's unpinned REMOTE plugins, so the
# gencode it bundles can differ from the gencode CI measured — and nothing re-checked the
# floor afterwards. Both smoke tests then install protobuf unconstrained, which by
# construction satisfies any gencode, so the skew was invisible end to end.
#
# These execute the new steps rather than reading them, for the same reason the block above
# does. That is not theoretical here: a read-only pass over this very workflow missed
# `git fetch --depth=0`, which git refuses outright ("depth 0 is not a positive number"),
# and which would have failed every publish.
# ══════════════════════════════════════════════════════════════════════════════════════════

PY_TESTS = REPO / "python" / "tests"


def _steps(job: str) -> list[dict]:
    return yaml.safe_load(PUBLISH.read_text())["jobs"][job]["steps"]


def _step(job: str, needle: str) -> dict:
    return next(s for s in _steps(job) if needle in str(s.get("name", "")))


def _step_names(job: str) -> list[str]:
    return [str(s.get("name", s.get("uses", ""))) for s in _steps(job)]


# ── the floor re-derivation step ──────────────────────────────────────────────────────────

_GENCODE_STUB = """\
from google.protobuf import runtime_version as _runtime_version

_runtime_version.ValidateProtobufRuntimeVersion(
    _runtime_version.Domain.PUBLIC, {major}, {minor}, {patch}, '', 'seam/api/v1/seam.proto'
)
"""

# Both calling-convention markers the grpcio guard knows about, so the stub tree exercises
# the same derivation the real stubs do rather than a degenerate one.
_GRPC_STUB = """\
channel.unary_unary('/seam.api.v1.Seam/Authorize', _registered_method=True)
server.add_registered_method_handlers('seam.api.v1.Seam', rpc_method_handlers)
"""

# A convention in NEITHER `_MARKERS` entry — the shape a future grpc plugin roll takes, per
# `test_grpcio_floor.py`'s own docstring: "the plugin's output convention changed once already".
# Deliberately shares no substring with either known marker, so `_markers_present()` returns `[]`.
_UNKNOWN_MARKER_GRPC_STUB = """\
channel.unary_unary('/seam.api.v1.Seam/Authorize', _new_calling_convention_v9=True)
"""

_PYPROJECT_STUB = """\
[project]
name = "seam-sdk"
version = "0.0.0"
dependencies = [
  "protobuf>={floor},<{cap}",
  "grpcio>={grpcio}",
]
"""


def _stub_repo(
    tmp_path: Path,
    *,
    floor: str,
    gencode: str,
    grpcio: str = "1.64",
    generated: bool = True,
    grpc_stub: str = _GRPC_STUB,
) -> Path:
    """A miniature repo with the SAME layout the floor guards resolve against.

    `generated=False` omits the `_gen` TREE, not merely the files in it. That distinction is the
    whole test: an empty `_gen/` makes `test_grpcio_floor.py`'s `assert sources` hard-fail, so the
    step exits non-zero for a reason that has nothing to do with the guard under test — which is
    how the first version of this passed with the guard deleted.

    They locate the tree from their own `__file__` (`parents[2]`), so copying the real test
    files into a stub tree makes them measure the stub's pyproject and stub's gencode. The
    logic under test is therefore the shipped logic, not a re-description of it.
    """
    root = tmp_path / "stubrepo"
    gen = root / "python" / "seam_sdk" / "_gen" / "seam" / "api" / "v1"
    if generated:
        gen.mkdir(parents=True)
    tests = root / "python" / "tests"
    tests.mkdir(parents=True)
    for name in ("test_protobuf_floor.py", "test_grpcio_floor.py"):
        shutil.copy(PY_TESTS / name, tests / name)

    major, minor, patch = (int(p) for p in gencode.split("."))
    if generated:
        (gen / "seam_pb2.py").write_text(
            _GENCODE_STUB.format(major=major, minor=minor, patch=patch)
        )
        (gen / "seam_pb2_grpc.py").write_text(grpc_stub)
    (root / "python" / "pyproject.toml").write_text(
        _PYPROJECT_STUB.format(floor=floor, cap=major + 1, grpcio=grpcio)
    )
    return root


def _inner_python() -> str:
    """An interpreter that can actually run the two floor guards.

    The step's first line installs `pytest grpcio`; the harness neuters that rather than
    reaching PyPI, so something on this machine has to already have them. CI's
    `workflow-guards` job installs exactly that list, so `sys.executable` qualifies there.
    Locally the outer suite may run on an interpreter without grpcio, so the repo venv is
    tried as well — `test_grpcio_floor.py` imports grpc at module scope and would otherwise
    error out for a reason that has nothing to do with the floor.
    """
    candidates = [sys.executable, str(REPO / "python" / ".venv" / "bin" / "python")]
    for exe in candidates:
        probe = subprocess.run(
            [exe, "-c", "import pytest, grpc"], capture_output=True, check=False
        )
        if probe.returncode == 0:
            return exe
    pytest.skip(f"no interpreter with both pytest and grpcio among {candidates}")


def _run_floor_step(root: Path) -> subprocess.CompletedProcess:
    """Run the workflow's floor step verbatim against `root`, with `pip install` neutered."""
    exe = _inner_python()
    bin_dir = root.parent / "bin"
    bin_dir.mkdir(exist_ok=True)
    (bin_dir / "python").write_text(
        textwrap.dedent(f"""\
        #!/usr/bin/env bash
        if [ "$1" = "-m" ] && [ "$2" = "pip" ]; then exit 0; fi
        exec {exe} "$@"
        """)
    )
    (bin_dir / "python").chmod(0o755)

    return subprocess.run(
        ["bash", "-c", _step("python-build", "re-derive the dependency floors")["run"]],
        cwd=root,
        env={
            "PATH": f"{bin_dir}:/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin",
            "HOME": str(root.parent),
        },
        capture_output=True,
        text=True,
        check=False,  # a non-zero exit IS the thing under test
    )


def test_the_floors_are_re_derived_after_generation_and_before_the_wheel_is_built() -> (
    None
):
    """Order is the whole mechanism. Re-deriving before `make generate` would measure the
    gencode of a previous run, which is exactly the stale answer `ci.yml` already gives."""
    names = _step_names("python-build")
    gen = next(i for i, n in enumerate(names) if "generate the transport stubs" in n)
    derive = next(
        i for i, n in enumerate(names) if "re-derive the dependency floors" in n
    )
    build = next(i for i, n in enumerate(names) if n.startswith("build ("))
    assert gen < derive < build, (
        f"floor re-derivation must sit between generation and build; got "
        f"generate={gen}, re-derive={derive}, build={build} in {names}"
    )


def test_a_floor_that_trails_the_gencode_fails_the_publish_step(tmp_path: Path) -> None:
    """v0.7.43, reconstructed: floor 7.35.1 declared over 7.36.0 gencode. This is the case
    that shipped, and the publish path must now refuse it."""
    root = _stub_repo(tmp_path, floor="7.35.1", gencode="7.36.0")
    p = _run_floor_step(root)
    assert p.returncode != 0, (
        "the publish step accepted a floor BELOW its own bundled gencode — this is the "
        f"0.7.43 defect and it must not pass:\n{p.stdout}{p.stderr}"
    )
    assert "Raise the floor to >=7.36.0" in p.stdout + p.stderr, (
        f"it failed, but not for the floor reason — check the harness:\n{p.stdout}{p.stderr}"
    )


def test_a_floor_that_matches_the_gencode_passes_the_publish_step(
    tmp_path: Path,
) -> None:
    """Guards the guard above: proves the red case is red for the floor, not because the
    harness cannot run the tests at all (a `-k` that matches nothing exits 5, not 0)."""
    root = _stub_repo(tmp_path, floor="7.36.0", gencode="7.36.0")
    p = _run_floor_step(root)
    assert p.returncode == 0, (
        f"a correctly-derived floor must publish:\n{p.stdout}{p.stderr}"
    )


def test_a_grpcio_floor_below_the_emitted_convention_fails_the_publish_step(
    tmp_path: Path,
) -> None:
    """The same skew in the other dependency: the stubs call
    `add_registered_method_handlers` (grpcio 1.64) while pyproject claims 1.63."""
    root = _stub_repo(tmp_path, floor="7.36.0", gencode="7.36.0", grpcio="1.63")
    p = _run_floor_step(root)
    assert p.returncode != 0, (
        f"a grpcio floor the emitted stubs outrun must not publish:\n{p.stdout}{p.stderr}"
    )
    assert "add_registered_method_handlers" in p.stdout + p.stderr, (
        f"failed for some other reason than the grpcio floor:\n{p.stdout}{p.stderr}"
    )


def test_an_unrecognised_grpc_convention_fails_the_publish_step(tmp_path: Path) -> None:
    """The hole `covers_every_convention` alone cannot see: a plugin roll that emits a THIRD
    calling-convention marker, in neither `_MARKERS` entry, leaves `_markers_present()` empty.
    `max()` over an empty sequence still raises — so this stub already made the OLD `-k` non-zero,
    just via an uncaught `ValueError` inside the wrong test, not via a refusal that names the
    problem. The second assertion below is what tells the two apart: it only holds once the `-k`
    selects `test_the_emitted_stubs_use_a_convention_this_guard_recognises`, the test whose whole
    job is to fire — with a message that says what happened — when no known marker matches."""
    root = _stub_repo(
        tmp_path,
        floor="7.36.0",
        gencode="7.36.0",
        grpc_stub=_UNKNOWN_MARKER_GRPC_STUB,
    )
    p = _run_floor_step(root)
    assert p.returncode != 0, (
        f"an unrecognised grpc calling-convention marker must not publish:\n{p.stdout}{p.stderr}"
    )
    assert "none of the known calling-convention markers" in p.stdout + p.stderr, (
        "failed, but not via the recognizer test's own message — the derivation's bare `max()` "
        f"crash is not the same guard as a named refusal:\n{p.stdout}{p.stderr}"
    )


def test_stubs_in_the_wrong_place_fail_rather_than_skip_the_guard(
    tmp_path: Path,
) -> None:
    """The guard's own blind spot, asserted shut.

    `test_protobuf_floor.py` calls `pytest.skip()` when `seam_pb2.py` is absent, and pytest exits
    **0** when every selected test skips — only *zero collected* is exit 5. So a `make generate`
    that succeeds while writing the tree somewhere else would leave the step green having checked
    nothing. Writing `_gen` in a place the package cannot import from is precisely the defect this
    job shipped once already, so "it was just generated, it must be there" is an assumption, not an
    assertion.
    """
    root = _stub_repo(tmp_path, floor="7.36.0", gencode="7.36.0", generated=False)
    p = _run_floor_step(root)
    assert p.returncode != 0, (
        "the floor guard passed with NO generated stubs to measure — it skipped, exited 0, and "
        f"would have published unchecked:\n{p.stdout}{p.stderr}"
    )
    # Anchored to the guard's OWN message, not merely to a non-zero exit. Without this the test
    # passes on any failure — which is exactly how its first version stayed green while the guard
    # it protects was deleted.
    assert "the generated tree is not at python/seam_sdk/_gen" in p.stdout + p.stderr, (
        "it failed, but not at the presence check — so this test would not notice that check "
        f"being removed:\n{p.stdout}{p.stderr}"
    )


# ── the floor-pinned wheel install ────────────────────────────────────────────────────────


def _floor_parse_snippet() -> str:
    """Just the `FLOOR=...`/`GRPCIO_FLOOR=...` derivations out of the build step — the part that
    can run without a wheel, a venv, or a network."""
    run = _step("python-build", "build (")["run"]
    return run[run.index("FLOOR=$(") : run.index("python -m venv /tmp/floorcheck")]


def _run_floor_parse(cwd: Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["bash", "-euo", "pipefail", "-c", _floor_parse_snippet()],
        cwd=cwd,
        env={"PATH": "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin"},
        capture_output=True,
        text=True,
        check=False,
    )


def test_the_floor_is_parsed_out_of_pyproject_rather_than_hardcoded(
    tmp_path: Path,
) -> None:
    (tmp_path / "pyproject.toml").write_text(
        _PYPROJECT_STUB.format(floor="7.36.0", cap=8, grpcio="1.64")
    )
    p = _run_floor_parse(tmp_path)
    assert p.returncode == 0, p.stdout + p.stderr
    assert "declared protobuf floor: 7.36.0" in p.stdout, p.stdout + p.stderr


def test_an_unparseable_pyproject_refuses_to_publish(tmp_path: Path) -> None:
    """Fail closed. If the pin's spelling ever changes, the wheel must not sail through
    unchecked — that silent pass is the shape of the defect this whole step exists for."""
    (tmp_path / "pyproject.toml").write_text('[project]\ndependencies = ["protobuf"]\n')
    p = _run_floor_parse(tmp_path)
    assert p.returncode == 1, p.stdout + p.stderr
    assert "could not parse the declared protobuf floor" in p.stdout + p.stderr


def test_no_grpcio_floor_declared_refuses_at_the_grpcio_branch(tmp_path: Path) -> None:
    """Phase 2's own named edge case: 'No grpcio floor declared at all → must be a refusal, not a
    skip.' `test_an_unparseable_pyproject_refuses_to_publish` above never actually exercises this —
    its `dependencies = ["protobuf"]` has no version at all, so `FLOOR` (the PROTOBUF branch) is
    already empty and the snippet `exit 1`s there, before `GRPCIO_FLOOR` is ever derived. The
    grpcio-specific refusal has therefore never been driven by this suite, even though the
    behaviour is correct when run directly (verified by hand: `GRPCIO_FLOOR=$(... ""` and the
    `[ -z "$GRPCIO_FLOOR" ]` guard does fire).

    This supplies a VALID protobuf floor — so the snippet gets PAST the first branch — and omits
    grpcio entirely, so the second, previously-untested branch is the one that actually fires.
    """
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "seam-sdk"\nversion = "0.0.0"\n'
        'dependencies = [\n  "protobuf>=7.36.0,<8",\n]\n'
    )
    p = _run_floor_parse(tmp_path)
    assert p.returncode == 1, p.stdout + p.stderr
    assert "could not parse the declared grpcio floor" in p.stdout + p.stderr, (
        f"failed, but not at the grpcio branch — so this test would not notice that refusal being "
        f"removed or short-circuited:\n{p.stdout}{p.stderr}"
    )
    # And prove it actually got PAST the protobuf branch, so this is not just a relabelled copy of
    # test_an_unparseable_pyproject_refuses_to_publish above.
    assert "could not parse the declared protobuf floor" not in p.stdout + p.stderr, (
        f"the protobuf branch fired instead — the declared floor above did not parse:\n"
        f"{p.stdout}{p.stderr}"
    )


def test_the_floor_pinned_install_has_no_unconstrained_fallback() -> None:
    """A `|| pip install dist/*.whl` rescue would recreate the exact blind spot: the
    unconstrained resolution always satisfies the gencode/convention, so it can only ever pass."""
    run = _step("python-build", "build (")["run"]
    tail = run[run.index("FLOOR=$(") :]
    assert 'protobuf==$FLOOR" "grpcio==$GRPCIO_FLOOR" dist/*.whl' in tail, (
        "the floor-pinned install is gone, or grpcio is no longer pinned in the SAME install as "
        "protobuf — the wheel's metadata is no longer checked end to end"
    )
    assert tail.count("/tmp/floorcheck/bin/python -m pip install") == 1, (
        "more than one install into the floor venv — a fallback resolution defeats the pin"
    )
    assert "from seam_sdk._gen.seam.api.v1 import seam_pb2" in tail, (
        "the floor venv must import seam_pb2 — that module's preamble is where protobuf's "
        "runtime-version check fires, and it is the entire assertion"
    )
    assert 'importlib.metadata.version("grpcio")' in tail, (
        "the floor venv must read grpcio's installed version back from metadata — 'some grpcio' "
        "installed is not the same assertion as 'grpcio AT the declared floor'"
    )
    assert "from seam_sdk._gen.seam.api.v1 import seam_pb2_grpc as rpc" in tail, (
        "the floor venv must exercise the grpc stub module — a calling-convention mismatch "
        "surfaces at stub construction or servicer registration, not at import"
    )
    assert (
        "add_SeamAdmissionServicer_to_server" in tail
        and "SeamAdmissionStub(channel)" in tail
    ), (
        "the floor venv must both construct a client stub and register a server-side servicer — "
        "the client and server calling conventions split across different grpcio versions"
    )


# ── the tag-ancestry guard ────────────────────────────────────────────────────────────────


def _git(cwd: Path, *args: str) -> str:
    return subprocess.run(
        ["git", *args], cwd=cwd, capture_output=True, text=True, check=True
    ).stdout.strip()


@pytest.fixture
def pushed_and_unpushed(tmp_path: Path) -> tuple[Path, str, str]:
    """A clone whose `origin/main` holds one commit, plus a local commit that never merged."""
    origin = tmp_path / "origin.git"
    wc = tmp_path / "wc"
    wc.mkdir()
    subprocess.run(
        ["git", "init", "-q", "--bare", "-b", "main", str(origin)], check=True
    )
    _git(wc, "init", "-q", "-b", "main")
    _git(wc, "config", "user.email", "t@example.invalid")
    _git(wc, "config", "user.name", "t")
    _git(wc, "remote", "add", "origin", str(origin))
    (wc / "a").write_text("a")
    _git(wc, "add", "-A")
    _git(wc, "commit", "-qm", "merged")
    merged = _git(wc, "rev-parse", "HEAD")
    _git(wc, "push", "-q", "origin", "main")
    (wc / "b").write_text("b")
    _git(wc, "add", "-A")
    _git(wc, "commit", "-qm", "never merged")
    unmerged = _git(wc, "rev-parse", "HEAD")
    return wc, merged, unmerged


def _run_ancestry(wc: Path, sha: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["bash", "-c", _step("version-check", "ancestor")["run"]],
        cwd=wc,
        env={
            "GITHUB_SHA": sha,
            "PATH": "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin",
            "HOME": str(wc.parent),
        },
        capture_output=True,
        text=True,
        check=False,
    )


def test_a_tag_on_a_merged_commit_publishes(
    pushed_and_unpushed: tuple[Path, str, str],
) -> None:
    wc, merged, _ = pushed_and_unpushed
    p = _run_ancestry(wc, merged)
    assert p.returncode == 0, p.stdout + p.stderr
    assert "is on origin/main — OK" in p.stdout


def test_a_tag_on_a_commit_that_never_merged_is_refused(
    pushed_and_unpushed: tuple[Path, str, str],
) -> None:
    """A tag can be pushed from any local commit. Without this, `ci-green` would happily
    resolve that commit's own CI run and publish code no reviewer ever saw on main."""
    wc, _, unmerged = pushed_and_unpushed
    p = _run_ancestry(wc, unmerged)
    assert p.returncode == 1, p.stdout + p.stderr
    assert "is not an ancestor of origin/main" in p.stdout + p.stderr


def test_the_ancestry_check_has_the_history_it_needs() -> None:
    """`actions/checkout` defaults to a depth-1 clone, in which `merge-base --is-ancestor`
    cannot answer and the guard refuses every release."""
    checkout = next(
        s for s in _steps("version-check") if "checkout" in str(s.get("uses", ""))
    )
    assert str(checkout.get("with", {}).get("fetch-depth")) == "0", (
        "version-check must check out full history for the ancestry assertion"
    )
    run = _step("version-check", "ancestor")["run"]
    commands = [ln for ln in run.splitlines() if not ln.lstrip().startswith("#")]
    assert not any("--depth=0" in ln for ln in commands), (
        'git rejects `--depth=0` outright ("depth 0 is not a positive number"), which '
        "would fail every publish"
    )


# ══════════════════════════════════════════════════════════════════════════════════════════
# registry-smoke: seam-sdk comes from one index, and nothing can bring in another one
# ══════════════════════════════════════════════════════════════════════════════════════════
#
# The step's real script, a real pip and two local indexes. Only the addresses and /tmp are replaced.

SMOKE = ("registry-smoke", "install the PUBLISHED wheel")
FETCH_WHEEL = ("registry-fetch", "fetch the PUBLISHED wheel")
FETCH_NPM = ("registry-fetch", "fetch the PUBLISHED npm")
SMOKE_NPM = ("registry-smoke", "install the PUBLISHED npm")
KEY = "not-a-real-key"
SDK_VERSION = "1.2.3"


def _wheel(root: Path, name: str, version: str, origin: str, *requires: str) -> None:
    """A minimal real wheel, whose module says where it came from, listed in a simple index."""
    module = name.replace("-", "_")
    info = f"{module}-{version}.dist-info"
    meta = f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n"
    files = {
        f"{module}/__init__.py": f"ORIGIN = {origin!r}\n",
        f"{info}/METADATA": meta + "".join(f"Requires-Dist: {r}\n" for r in requires),
        f"{info}/WHEEL": "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
    }
    record = f"{info}/RECORD"
    files[record] = "".join(f"{f},,\n" for f in [*files, record])
    page = root / "simple" / name
    page.mkdir(parents=True, exist_ok=True)
    wheel = page / f"{module}-{version}-py3-none-any.whl"
    with zipfile.ZipFile(wheel, "w") as z:
        for f, text in files.items():
            z.writestr(f, text)
    sha = hashlib.sha256(wheel.read_bytes()).hexdigest()
    with (page / "index.html").open("a") as f:
        f.write(f'<a href="{wheel.name}#sha256={sha}">{wheel.name}</a><br>\n')


class _Index(http.server.SimpleHTTPRequestHandler):
    def do_GET(self) -> None:
        server = self.server
        server.asked.append(self.path)  # type: ignore[attr-defined]
        if server.token and self.headers.get("Authorization") != server.token:  # type: ignore[attr-defined]
            self.send_error(401)
        elif len(server.asked) <= server.absent:  # type: ignore[attr-defined]
            self.send_error(404)
        else:
            super().do_GET()

    def log_message(self, *args: object) -> None:
        pass


@contextlib.contextmanager
def _serve(root: Path, token: str = "", absent: int = 0):
    root.mkdir(exist_ok=True)
    handler = functools.partial(_Index, directory=str(root))
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
        server.asked = []  # type: ignore[attr-defined]
        server.absent = absent  # type: ignore[attr-defined]
        server.token = (  # type: ignore[attr-defined]
            token and "Basic " + base64.b64encode(f"token:{token}".encode()).decode()
        )
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            yield server
        finally:
            server.shutdown()


def _run_steps(
    steps: list[tuple[str, str]],
    tmp: Path,
    version: str,
    swaps: list[tuple[str, str]],
    between: Callable[[str], None] | None = None,
    **extra: str,
) -> subprocess.CompletedProcess:
    """Run (job, step) one after the other up to the vectors, until one fails, each with only the
    environment that the step declares. Returns the last one, with everything that was said."""
    bin_dir = tmp / "bin"
    bin_dir.mkdir()
    (bin_dir / "sleep").write_text("#!/bin/bash\nexit 0\n")
    (bin_dir / "sleep").chmod(0o755)
    (bin_dir / "python").symlink_to(sys.executable)
    out = ""
    outputs: dict[str, str] = {}
    for job, needle in steps:
        step = _step(job, needle)
        declared = {}
        for k, v in step.get("env", {}).items():
            if "secrets." in v:
                declared[k] = KEY
            else:  # `needs.<job>.outputs.<name>`, which that job takes from its step of the same name
                [name] = re.findall(
                    r"^\$\{\{ needs\.registry-fetch\.outputs\.(\w+) \}\}$", v
                )
                declared[k] = outputs[name]
        said = tmp / "github-output"
        said.write_text("")
        script = re.split(r"cd /tmp && /tmp/registrycheck|VECTORS=", step["run"])[0]
        for old, new in [*swaps, ("/tmp/", f"{tmp}/")]:
            script = script.replace(old, new)
        code = "\n".join(ln for ln in script.splitlines() if ln.strip()[:1] != "#")
        assert "https://" not in code, (
            "an address was not replaced; the test would use the network"
        )
        env = {
            "PATH": f"{bin_dir}:{os.environ['PATH']}",
            "HOME": str(tmp),
            "GITHUB_REF_NAME": f"v{version}",
            "GITHUB_WORKSPACE": str(REPO),
            "PIP_DISABLE_PIP_VERSION_CHECK": "1",
            "GITHUB_OUTPUT": str(said),
            **declared,
            **extra,
        }
        r = subprocess.run(
            ["bash", "-c", script], env=env, cwd=tmp, capture_output=True, text=True
        )
        out += r.stdout + r.stderr
        if r.returncode:
            break
        if "id" in step:
            [line] = said.read_text().splitlines()
            assert re.fullmatch(r"sha256=[0-9a-f]{64}", line), (
                "only a hash may be handed on"
            )
            outputs[step["id"]] = line.removeprefix("sha256=")
        if between:
            between(needle)
    r.stdout, r.stderr = out, ""
    return r


def _smoke(
    tmp: Path,
    version: str = SDK_VERSION,
    absent: int = 0,
    between: Callable[[str], None] | None = None,
    **extra_env: str,
) -> tuple[subprocess.CompletedProcess, list, str]:
    """The Python half. Returns the result, what the public index was asked for, and where the
    installed seam-sdk came from."""
    with (
        _serve(tmp / "registry", KEY, absent) as registry,
        _serve(tmp / "public") as public,
    ):
        swaps = [
            ("https://token:", "http://token:"),
            (
                "dl.cloudsmith.io/basic/zer07labs/internal/python",
                f"127.0.0.1:{registry.server_port}",
            ),
            ("https://pypi.org", f"http://127.0.0.1:{public.server_port}"),
            ("INTERVAL=30", "INTERVAL=0"),
            ("ATTEMPTS=10", "ATTEMPTS=2"),
            ("ATTEMPTS=3", "ATTEMPTS=2"),
        ]
        extra = {k: v.format(public=public.server_port) for k, v in extra_env.items()}
        # For the venv step's own `pip install --upgrade pip`, so the test needs no network.
        extra["PIP_INDEX_URL"] = f"http://127.0.0.1:{public.server_port}/simple/"
        r = _run_steps([FETCH_WHEEL, SMOKE], tmp, version, swaps, between, **extra)
        asked = list(public.asked)  # type: ignore[attr-defined]
    python = tmp / "registrycheck/bin/python"
    if not python.exists():  # refused before the second job made its venv
        return r, asked, ""
    show = "import seam_sdk as s; print(s.ORIGIN)"
    origin = subprocess.run(
        [str(python), "-c", show], capture_output=True, text=True
    ).stdout.strip()
    return r, asked, origin


def _said(r: subprocess.CompletedProcess) -> str:
    return r.stdout + r.stderr


@pytest.fixture
def indexes(tmp_path: Path) -> Path:
    """The registry has seam-sdk; the public index has its dependency."""
    _wheel(tmp_path / "registry", "seam-sdk", SDK_VERSION, "registry", "some-dep>=1")
    _wheel(tmp_path / "public", "some-dep", "1.0", "public")
    return tmp_path


def test_the_smoke_installs_the_registry_wheel_and_its_dependencies(
    indexes: Path,
) -> None:
    r, asked, origin = _smoke(indexes)
    assert r.returncode == 0, _said(r)
    assert origin == "registry"
    assert any("some-dep" in p for p in asked), (
        "dependencies come from the public index"
    )


@pytest.mark.parametrize("version", [SDK_VERSION, f"{SDK_VERSION}.post1", "9.9.9"])
def test_the_public_index_is_never_asked_for_seam_sdk(
    version: str, indexes: Path
) -> None:
    _wheel(indexes / "public", "seam-sdk", version, "public")
    r, asked, origin = _smoke(indexes)
    assert r.returncode == 0, _said(r)
    assert origin == "registry"
    assert not [p for p in asked if "seam-sdk" in p or "seam_sdk" in p]


def test_a_version_only_the_public_index_has_is_a_refusal(indexes: Path) -> None:
    shutil.rmtree(indexes / "registry")
    _wheel(indexes / "public", "seam-sdk", SDK_VERSION, "public")
    r, _, origin = _smoke(indexes)
    assert r.returncode != 0 and origin == ""
    assert "from the registry failed 2 times" in _said(r)


@pytest.mark.parametrize(
    "wants", ["seam-sdk==9.9.9", "seam_sdk>1.2.3", "Seam.SDK==9.9.9"]
)
def test_a_dependency_cannot_replace_seam_sdk(wants: str, indexes: Path) -> None:
    _wheel(indexes / "public", "some-dep", "1.1", "public", wants)
    _wheel(indexes / "public", "seam-sdk", "9.9.9", "public")
    # Only the dependency version that asks for another seam-sdk may be chosen.
    _wheel(indexes / "registry", "seam-sdk", SDK_VERSION, "registry", "some-dep==1.1")
    page = indexes / "registry/simple/seam-sdk/index.html"
    page.write_text(page.read_text().splitlines()[-1])
    r, _, origin = _smoke(indexes)
    assert r.returncode != 0 and origin == "", _said(r)


def test_pip_settings_on_the_runner_cannot_add_an_index(indexes: Path) -> None:
    shutil.rmtree(indexes / "registry")
    _wheel(indexes / "public", "seam-sdk", SDK_VERSION, "public")
    r, _, origin = _smoke(
        indexes, PIP_EXTRA_INDEX_URL="http://127.0.0.1:{public}/simple/"
    )
    assert r.returncode != 0 and origin == ""
    assert "from the registry failed 2 times" in _said(r), (
        "the added index was consulted"
    )


def test_a_registry_page_that_links_elsewhere_is_a_refusal(indexes: Path) -> None:
    _wheel(indexes / "public", "seam-sdk", SDK_VERSION, "public")
    page = indexes / "registry/simple/seam-sdk/index.html"
    with _serve(indexes / "public") as other:
        elsewhere = f'href="http://127.0.0.1:{other.server_port}/simple/seam-sdk/'
        page.write_text(
            (indexes / "public/simple/seam-sdk/index.html")
            .read_text()
            .replace('href="', elsewhere)
        )
        r, _, origin = _smoke(indexes)
    assert r.returncode != 0 and origin == ""
    assert "page points to" in _said(r)


@pytest.mark.parametrize("fragment", ["", "#md5="])
def test_the_smoke_does_not_depend_on_how_the_registry_states_a_hash(
    fragment: str, indexes: Path
) -> None:
    page = indexes / "registry/simple/seam-sdk"
    [wheel] = page.glob("*.whl")
    if fragment:
        fragment += hashlib.md5(wheel.read_bytes()).hexdigest()
    (page / "index.html").write_text(
        f'<a href="{wheel.name}{fragment}">{wheel.name}</a>'
    )
    r, _, origin = _smoke(indexes)
    assert r.returncode == 0 and origin == "registry", _said(r)


def test_a_pip_conf_on_the_runner_cannot_add_an_index(indexes: Path) -> None:
    shutil.rmtree(indexes / "registry")
    _wheel(indexes / "public", "seam-sdk", SDK_VERSION, "public")
    # A folder of wheels needs no port, so it can be written before the servers run.
    links = indexes / "public/simple/seam-sdk"
    for conf in (".config/pip/pip.conf", ".pip/pip.conf"):
        (indexes / conf).parent.mkdir(parents=True)
        (indexes / conf).write_text(f"[global]\nfind-links = {links}\n")
    r, _, origin = _smoke(indexes)
    assert r.returncode != 0 and origin == "", _said(r)
    assert "from the registry failed 2 times" in _said(r), (
        "the added index was consulted"
    )


def test_a_dependency_that_accepts_a_newer_seam_sdk_does_not_bring_it(
    indexes: Path,
) -> None:
    shutil.rmtree(indexes / "public")
    _wheel(indexes / "public", "some-dep", "1.0", "public", "seam-sdk>=1.0")
    _wheel(indexes / "public", "seam-sdk", "9.9.9", "public")
    r, asked, origin = _smoke(indexes)
    assert r.returncode == 0 and origin == "registry", _said(r)
    assert not [p for p in asked if "seam-sdk" in p]


def _with_fake_pip(
    url: str = "https://r.example/w.whl", **behaviour
) -> tuple[list, str]:
    """The script's own checks, for cases a real pip never produces. Returns the pip commands it ran
    and its last words. `downloads` and `installs` are the answers of those two, in order; `file` is the wheel's
    content; `final` is what the last report says was installed (None: the downloaded wheel)."""
    script = REPO / "scripts/install_published_wheel.py"
    ns: dict = {"__name__": "under_test"}
    exec(compile(script.read_text(), str(script), "exec"), ns)
    downloads = list(behaviour.get("downloads", [True]))
    installs = list(behaviour.get("installs", [True]))
    calls: list[str] = []

    def pip(_python: str, _index: str, *args: str) -> bool:
        if args[0] == "download":
            calls.append("download")
            if not downloads.pop(0):
                return False
            dest = Path(args[args.index("--dest") + 1])
            (dest / "seam_sdk-1.2.3-py3-none-any.whl").write_bytes(
                behaviour.get("file", b"wheel")
            )
            return True
        dry = "--dry-run" in args
        calls.append("resolve" if dry else "install")
        if not dry and not installs.pop(0):
            return False
        final = behaviour.get("final") or Path(args[-1]).absolute().as_uri()
        hashes = {"sha256": hashlib.sha256(b"wheel").hexdigest()}
        info = {"url": url if dry else final, "archive_info": {"hashes": hashes}}
        item = {"metadata": {"name": "seam-sdk"}, "download_info": info}
        Path(args[args.index("--report") + 1]).write_text(
            json.dumps({"install": [item]})
        )
        return True

    ns["pip"] = pip
    with pytest.MonkeyPatch.context() as m, tempfile.TemporaryDirectory() as tmp:
        m.setenv("SEAM_INDEX", "https://token:x@r.example/simple/")
        m.setenv("DEPS_INDEX", "https://d.example/simple/")
        m.setenv("INTERVAL", "0")
        try:
            ns["fetch"]("python", f"{tmp}/wheel", SDK_VERSION)
            ns["install"]("python", f"{tmp}/wheel")
        except SystemExit as e:
            return calls, str(e)
    return calls, "ok"


def test_the_fake_pip_run_succeeds_when_nothing_is_wrong() -> None:
    assert _with_fake_pip() == (["resolve", "download", "install"], "ok")


def test_a_file_that_is_not_the_one_the_registry_named_is_a_refusal() -> None:
    calls, said = _with_fake_pip(file=b"another file")
    assert "is not the file" in said and "install" not in calls


@pytest.mark.parametrize(
    "url", ["http://r.example/w.whl", "https://not-r.example/w.whl"]
)
def test_another_origin_is_never_a_download_to_install(url: str) -> None:
    calls, said = _with_fake_pip(url=url)
    assert "page points to" in said and calls == ["resolve"]


def test_a_download_that_fails_at_first_is_tried_again() -> None:
    calls, said = _with_fake_pip(downloads=[False, True])
    assert said == "ok" and calls == ["resolve", "download"] * 2 + ["install"]


def test_what_was_installed_is_read_back() -> None:
    _, said = _with_fake_pip(final="https://d.example/seam_sdk-1.2.3-py3-none-any.whl")
    assert "something other than" in said


def test_a_dependency_install_that_fails_at_first_is_tried_again() -> None:
    calls, said = _with_fake_pip(installs=[False, True])
    assert said == "ok" and calls == ["resolve", "download", "install", "install"]


def test_pip_gets_a_fixed_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    script = REPO / "scripts/install_published_wheel.py"
    ns: dict = {"__name__": "under_test"}
    exec(compile(script.read_text(), str(script), "exec"), ns)
    seen: list[dict] = []

    def run(_cmd: list, env: dict) -> subprocess.CompletedProcess:
        seen.append(env)
        return subprocess.CompletedProcess([], 0)

    ns["subprocess"] = type("Spy", (), {"run": staticmethod(run)})
    for name in ("SEAM_INDEX", "CLOUDSMITH_API_KEY", "PIP_FIND_LINKS", "PYTHONPATH"):
        monkeypatch.setenv(name, KEY)
    ns["pip"]("python", "https://d.example/simple/", "install", "x")
    [env] = seen
    assert KEY not in env.values()
    assert {k: v for k, v in env.items() if k.startswith("PIP_")} == {
        "PIP_CONFIG_FILE": os.devnull,
        "PIP_NO_CACHE_DIR": "1",
        "PIP_DISABLE_PIP_VERSION_CHECK": "1",
        "PIP_INDEX_URL": "https://d.example/simple/",
    }


def _registry_jobs() -> tuple[dict, dict]:
    jobs = yaml.safe_load(PUBLISH.read_text())["jobs"]
    return jobs["registry-fetch"], jobs["registry-smoke"]


def test_the_job_that_runs_public_packages_names_no_secret_and_has_no_permission() -> (
    None
):
    """A runner keeps every secret its job names until the job ends, so the split is between jobs."""
    _, smoke = _registry_jobs()
    assert smoke["permissions"] == {}
    text = str(smoke).lower()
    assert "secrets" not in text and "token" not in text
    assert smoke["needs"] == ["registry-fetch"]


def test_the_job_with_the_credential_installs_nothing() -> None:
    fetch, _ = _registry_jobs()
    script = "\n".join(s.get("run", "") for s in fetch["steps"])
    for word in (" install ", " -m venv", "npm ci", "npx", "GITHUB_ENV", "GITHUB_PATH"):
        assert word not in script, f"{word.strip()} in the job that has the credential"
    assert "npm pack --silent --ignore-scripts" in script


def test_both_jobs_use_pinned_actions_and_store_no_credential() -> None:
    for job in _registry_jobs():
        used = [s for s in job["steps"] if "uses" in s]
        for s in used:
            assert re.search(r"@[0-9a-f]{40}$", s["uses"]), f"{s['uses']} is not pinned"
        [checkout] = [s for s in used if "/checkout@" in s["uses"]]
        assert checkout["with"]["persist-credentials"] is False


def test_both_jobs_run_on_githubs_own_runners() -> None:
    """The files go from one job to the other through a cache, so both must use the same cache store."""
    for job in _registry_jobs():
        assert re.fullmatch(r"ubuntu-\d\d\.\d\d", str(job["runs-on"])), job["runs-on"]
        assert "blacksmith" not in str(job).lower()


def test_the_packages_are_handed_over_by_exact_key_and_never_as_an_artifact() -> None:
    fetch, smoke = _registry_jobs()
    uses = [s.get("uses", "") for s in fetch["steps"]]
    assert "/cache/save@" in uses[-2] and "/cache/restore@" in uses[-1]
    save, looked_up = (s["with"] for s in fetch["steps"][-2:])
    assert looked_up == {**save, "lookup-only": True, "fail-on-cache-miss": True}
    [restore] = [
        s["with"] for s in smoke["steps"] if "/cache/restore@" in s.get("uses", "")
    ]
    assert "github.run_id" in save["key"] and "github.run_attempt" in save["key"]
    assert fetch["outputs"]["key"] == save["key"]
    assert restore["key"] == "${{ needs.registry-fetch.outputs.key }}"
    assert restore["path"] == save["path"]
    assert restore["fail-on-cache-miss"] is True and "restore-keys" not in restore
    for name, output in (("wheel", FETCH_WHEEL), ("npm", FETCH_NPM)):
        assert fetch["outputs"][name] == f"${{{{ steps.{name}.outputs.sha256 }}}}"
        assert _step(*output)["id"] == name
    assert "upload-artifact" not in PUBLISH.read_text()


def test_a_wheel_changed_between_the_jobs_is_not_installed(indexes: Path) -> None:
    def change(after: str) -> None:
        if after == FETCH_WHEEL[1]:
            [wheel] = (indexes / "published/wheel").iterdir()
            wheel.write_bytes(wheel.read_bytes() + b"x")

    r, asked, origin = _smoke(indexes, between=change)
    assert r.returncode != 0 and origin == "" and asked == []
    assert "not the file registry-fetch downloaded" in _said(r)


def _files_with_the_key(tmp: Path) -> list[str]:
    files = [p for p in tmp.rglob("*") if p.is_file() and not p.is_symlink()]
    return [str(p) for p in files if KEY.encode() in p.read_bytes()]


def test_the_wheel_steps_leave_no_credential_on_disk(indexes: Path) -> None:
    r, _, origin = _smoke(indexes)
    assert r.returncode == 0 and origin == "registry", _said(r)
    assert _files_with_the_key(indexes) == []


def _npm_registry(root: Path, tarball: Path) -> None:
    """A registry that has the one package: its document and its tarball."""
    data = tarball.read_bytes()
    dist = {
        "tarball": "http://REGISTRY/pkg.tgz",
        "integrity": "sha512-"
        + base64.b64encode(hashlib.sha512(data).digest()).decode(),
    }
    name = "@zer07labs/seam-sdk"
    doc = {
        "name": name,
        "dist-tags": {"latest": SDK_VERSION},
        "versions": {SDK_VERSION: {"name": name, "version": SDK_VERSION, "dist": dist}},
    }
    root.mkdir()
    (root / "pkg.tgz").write_bytes(data)
    (root / "@zer07labs").mkdir()
    (root / "@zer07labs/seam-sdk").write_text(json.dumps(doc))


@pytest.mark.parametrize("case", ["right", "wrong key", "changed between the jobs"])
def test_the_npm_package_is_fetched_with_the_key_and_installed_without(
    case: str, tmp_path: Path
) -> None:
    src = tmp_path / "src"
    src.mkdir()
    hook = f"touch {tmp_path}/script-ran"
    package = {
        "name": "@zer07labs/seam-sdk",
        "version": SDK_VERSION,
        "scripts": {"postinstall": hook},
    }
    (src / "package.json").write_text(json.dumps(package))
    subprocess.run(
        ["npm", "pack", "--silent", "--pack-destination", str(tmp_path)],
        cwd=src,
        check=True,
    )
    [tarball] = tmp_path.glob("*.tgz")
    _npm_registry(tmp_path / "registry", tarball)

    def between(after: str) -> None:
        assert not (tmp_path / "npmfetch").exists(), (
            "npm's settings and cache must be gone"
        )
        if after == FETCH_NPM[1] and case.startswith("changed"):
            [fetched] = (tmp_path / "published/npm").iterdir()
            fetched.write_bytes(fetched.read_bytes() + b"x")

    with _serve(tmp_path / "registry") as registry:
        registry.token = "Bearer " + ("another-key" if case == "wrong key" else KEY)  # type: ignore[attr-defined]
        address = f"127.0.0.1:{registry.server_port}"
        doc = tmp_path / "registry/@zer07labs/seam-sdk"
        doc.write_text(doc.read_text().replace("REGISTRY", address))
        swaps = [
            ("https://npm.cloudsmith.io/zer07labs/internal", f"http://{address}"),
            ("npm.cloudsmith.io/zer07labs/internal", address),
            ("seq 1 10", "seq 1 2"),
        ]
        extra = {"npm_config_fetch_retries": "0", "npm_config_audit": "false"}
        r = _run_steps(
            [FETCH_NPM, SMOKE_NPM], tmp_path, SDK_VERSION, swaps, between, **extra
        )
    installed = tmp_path / "npmsmoke/node_modules/@zer07labs/seam-sdk/package.json"
    if case == "right":
        assert r.returncode == 0 and installed.exists(), _said(r)
        assert not (tmp_path / "script-ran").exists()
    else:
        why = (
            "never became downloadable"
            if case == "wrong key"
            else "not the file registry-fetch"
        )
        assert r.returncode != 0 and not installed.exists() and why in _said(r)
    assert not (tmp_path / "npmfetch").exists()
    assert _files_with_the_key(tmp_path) == []


@pytest.mark.parametrize("failures", [2, 3])
def test_the_npm_install_is_retried_and_says_when_it_fails(
    failures: int, tmp_path: Path
) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "sleep").write_text("#!/bin/bash\n")
    (bin_dir / "npm").write_text(
        f"""#!/bin/bash
[ "$1" = install ] || exit 0
echo x >> {tmp_path}/tries
[ "$(wc -l < {tmp_path}/tries)" -gt {failures} ]
"""
    )
    for f in bin_dir.iterdir():
        f.chmod(0o755)
    package = tmp_path / "published/npm/p.tgz"
    package.parent.mkdir(parents=True)
    package.write_bytes(b"p")
    script = (
        _step(*SMOKE_NPM)["run"].split("VECTORS=")[0].replace("/tmp/", f"{tmp_path}/")
    )
    env = {
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        "SHA256": hashlib.sha256(b"p").hexdigest(),
    }
    r = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True)
    assert len((tmp_path / "tries").read_text().splitlines()) == 3
    assert (r.returncode == 0) == (failures == 2)
    assert ("::error::" in r.stdout) == (failures == 3)


def test_a_dependency_that_would_have_to_be_built_is_not_installed(
    indexes: Path,
) -> None:
    shutil.rmtree(indexes / "public")
    page = indexes / "public/simple/some-dep"
    page.mkdir(parents=True)
    (page / "some_dep-1.0.tar.gz").write_bytes(b"never opened")
    (page / "index.html").write_text(
        '<a href="some_dep-1.0.tar.gz">some_dep-1.0.tar.gz</a>'
    )
    r, asked, _ = _smoke(indexes)
    assert r.returncode != 0
    assert not [p for p in asked if p.endswith(".tar.gz")]


def test_a_wheel_that_appears_a_little_later_is_installed(indexes: Path) -> None:
    r, _, origin = _smoke(indexes, absent=1)
    assert r.returncode == 0 and origin == "registry", _said(r)
    assert "attempt 1:" in r.stdout


def test_a_pre_release_is_found_under_pythons_spelling(indexes: Path) -> None:
    _wheel(indexes / "registry", "seam-sdk", "1.3.0rc1", "registry-rc")
    r, _, origin = _smoke(indexes, version="1.3.0-rc.1")
    assert r.returncode == 0 and origin == "registry-rc", _said(r)


# ── the key that uploads ──────────────────────────────────────────────────────────────────────

PACK, UPLOAD_NPM = ("npm-build", "build and check the tarball"), ("npm", "upload the checked tarball")
BUILD, UPLOAD_WHEEL = ("python-build", "build ("), ("python", "upload the checked wheel")
NPM_UPLOAD = REPO / "scripts/npm_upload.sh"
UPLOADS = {
    UPLOAD_NPM: "./scripts/npm_upload.sh",
    UPLOAD_WHEEL: "twine upload",
    ("publish-verify", "publish to Cloudsmith"): "cargo publish --no-verify",
}


def _code(run: str) -> str:
    return "\n".join(ln for ln in run.splitlines() if ln.strip()[:1] != "#")


def test_only_the_steps_that_upload_get_the_key_and_they_build_nothing() -> None:
    jobs = yaml.safe_load(PUBLISH.read_text())["jobs"]
    got = {}
    for job, spec in jobs.items():
        rest = str({k: v for k, v in spec.items() if k != "steps"})
        assert "secrets." not in rest, f"{job}: every step of the job would get it"
        for step in spec["steps"]:
            if "CLOUDSMITH_PUBLISH_API_KEY" in str(step.get("env", "")) + str(step.get("with", "")):
                got[(job, step["name"])] = _code(step["run"])
            assert "secrets." not in step.get("run", ""), step["name"]
    assert set(got) == {(job, _step(job, name)["name"]) for job, name in UPLOADS}
    for (job, name), command in UPLOADS.items():
        code = got[(job, _step(job, name)["name"])]
        assert command in code
        for word in (" install ", "npm ci", "npm run", "npm pack", "-m build", "cargo build", "cargo test", "make "):
            assert word not in code, f"{word.strip()} in {job}: {name}"
        assert "GITHUB_ENV" not in code


def test_no_job_with_the_publish_key_runs_what_a_build_brings_along() -> None:
    """A runner keeps every secret its job names until the job ends, so the split is between jobs."""
    jobs = yaml.safe_load(PUBLISH.read_text())["jobs"]
    held = {job for job, spec in jobs.items() if "CLOUDSMITH_PUBLISH_API_KEY" in str(spec)}
    assert held == {"npm", "python", "publish-verify"}
    for job in held:
        code = "\n".join(_code(s.get("run", "")) for s in jobs[job]["steps"])
        code += "\n" + _code(NPM_UPLOAD.read_text()) if job == "npm" else ""
        installs = [ln for ln in code.splitlines() if re.search(r"\b(install|download)\b", ln)]
        if job == "python":
            [line] = installs
            steps = jobs[job]["steps"]
            [at] = [n for n, s in enumerate(steps) if line in s.get("run", "")]
            assert at < min(n for n, s in enumerate(steps) if "secrets." in str(s)), "no key exists yet when pip runs"
            assert "--require-hashes --only-binary :all: -r scripts/twine-requirements.txt" in line
        else:
            assert installs == []
        for word in ("npm ci", "npm run", "npx", "npm pack", "-m build", "cargo test", "cargo build", "make ", "buf "):
            assert word not in code, f"{word.strip()} in {job}, which has the key"
        assert "BUF_TOKEN" not in str(jobs[job])


@pytest.mark.parametrize("tool", ["twine", "cloudsmith-cli"])
def test_the_tool_and_all_it_needs_are_pinned_by_hash(tool: str) -> None:
    text = _code((REPO / f"scripts/{tool}-requirements.txt").read_text())
    entries = re.split(r"\n(?=\S)", text.strip())
    assert any(e.startswith(f"{tool}==") for e in entries)
    for e in entries:
        assert re.fullmatch(r"[a-z0-9-]+==[0-9][0-9a-z.]*( \\\n +--hash=sha256:[0-9a-f]{64})+", e), e


@pytest.mark.parametrize("same", [True, False])
def test_buf_is_installed_only_if_it_is_the_expected_file(same: bool, tmp_path: Path) -> None:
    assert os.access(REPO / "scripts/install_buf.sh", os.X_OK)
    script = (REPO / "scripts/install_buf.sh").read_text()
    [sha] = re.findall(r"^SHA256=([0-9a-f]{64})$", script, re.M)
    script = script.replace(sha, hashlib.sha256(b"buf").hexdigest())
    curl = tmp_path / "curl"
    curl.write_text(
        f"#!/bin/bash\necho \"$*\" > {tmp_path}/asked\n"
        f'while [ "$1" != -o ]; do shift; done\nprintf {"buf" if same else "other"} > "$2"\n'
    )
    curl.chmod(0o755)
    env = {"PATH": f"{tmp_path}:{os.environ['PATH']}", "RUNNER_TEMP": str(tmp_path), "GITHUB_PATH": f"{tmp_path}/path"}
    r = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True)
    flags = f"-sSfL --proto =https --retry 5 --retry-all-errors --max-time 120 -o {tmp_path}/buf/download "
    url = r"https://github\.com/bufbuild/buf/releases/download/v\d+\.\d+\.\d+/buf-Linux-x86_64\n"
    assert re.fullmatch(re.escape(flags) + url, (tmp_path / "asked").read_text())
    assert (r.returncode == 0) == same and (tmp_path / "path").exists() == same
    assert [f.name for f in (tmp_path / "buf").iterdir()] == (["buf"] if same else [])
    if same:
        assert os.access(tmp_path / "buf/buf", os.X_OK) and (tmp_path / "path").read_text() == f"{tmp_path}/buf\n"


def test_every_workflow_installs_buf_that_way() -> None:
    for path in sorted((REPO / ".github/workflows").glob("*.y*ml")):
        assert "buf-setup-action" not in path.read_text() and "buf-action" not in path.read_text(), path.name
        for job, spec in yaml.safe_load(path.read_text())["jobs"].items():
            runs = [_code(s.get("run", "")) for s in spec.get("steps", [])]
            uses = [n for n, r in enumerate(runs) if re.search(r"\bbuf |make generate", r)]
            if uses:
                assert "./scripts/install_buf.sh" in runs[: uses[0]], f"{path.name}: {job}"


def test_what_needs_no_key_is_done_before_either_upload(tmp_path: Path) -> None:
    ready = yaml.safe_load(PUBLISH.read_text())["jobs"]["upload-ready"]
    assert "secrets." not in str(ready) and ready["needs"] == ["npm-build", "python-build"]
    install = _step("python", "install twine by hash")["run"].strip()
    assert _step("upload-ready", "twine installs")["run"].strip().startswith(install)
    for name, content in (("packed", b"npm"), ("dist", b"wheel")):
        (tmp_path / name).mkdir()
        (tmp_path / name / "file").write_bytes(content)
    check = _step("upload-ready", "both are the files")
    assert check["env"] == {
        "NPM": "${{ needs.npm-build.outputs.sha256 }}",
        "PYTHON": "${{ needs.python-build.outputs.sha256 }}",
    }
    right = {"NPM": _set_hash(tmp_path / "packed"), "PYTHON": _set_hash(tmp_path / "dist")}
    for wrong in ("", "NPM", "PYTHON"):
        env = {"PATH": os.environ["PATH"], **right, **({wrong: "0" * 64} if wrong else {})}
        script = check["run"].replace("/tmp/", f"{tmp_path}/")
        r = subprocess.run(["bash", "-ec", script], env=env, capture_output=True, text=True)
        assert (r.returncode != 0) == bool(wrong), _said(r)


def _set_hash(folder: Path) -> str:
    run = subprocess.run("sha256sum ./* | sha256sum", shell=True, cwd=folder, capture_output=True, text=True, check=True)
    return run.stdout.split()[0]


def test_every_step_that_installs_packages_to_build_runs_in_the_container() -> None:
    """On the runner itself a build job runs our own scripts and the pinned actions, and nothing else."""
    for job, image, count in (("npm-build", "node", 1), ("python-build", "python", 2)):
        inside = [s for s in _steps(job) if "in_container.sh" in s.get("shell", "")]
        assert len(inside) == count
        for s in inside:
            up = "../" if "working-directory" in s else ""
            assert s["shell"] == f"bash {up}scripts/in_container.sh {image} {{0}}"
            assert "env" not in s
        for s in _steps(job):
            if "run" in s and s not in inside:
                assert "shell" not in s
                for word in ("npm ", "node ", "pip ", "python ", "/out"):
                    assert word not in _code(s["run"]), f"{word.strip()} on the runner in {job}: {s['name']}"


def test_what_the_container_is_given(tmp_path: Path) -> None:
    repo, bin_dir, temp = tmp_path / "repo", tmp_path / "bin", tmp_path / "temp"
    for d in (repo / "scripts", repo / "ts", bin_dir, temp):
        d.mkdir(parents=True)
    shutil.copy(REPO / "scripts/in_container.sh", repo / "scripts")
    (repo / "ts/source.ts").write_text("x")
    _git(repo, "init", "-q")
    _git(repo, "add", "-A")
    _git(repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qm", "x")
    (repo / "ts/generated.ts").write_text("not in git, but part of the sources")
    (bin_dir / "docker").write_text(f"#!/bin/bash\nprintf '%s\\n' \"$@\" > {tmp_path}/got\nexit 7\n")
    (bin_dir / "docker").chmod(0o755)
    env = {"PATH": f"{bin_dir}:{os.environ['PATH']}", "RUNNER_TEMP": str(temp), "HOME": str(tmp_path)}
    env |= {"BUF_TOKEN": KEY, "ACTIONS_RUNTIME_TOKEN": KEY}
    command = ["bash", "../scripts/in_container.sh", "node", "/runner/step"]
    r = subprocess.run(command, env=env, cwd=repo / "ts", capture_output=True, text=True)
    assert r.returncode == 7, "the step's own exit code: " + _said(r)
    got = (tmp_path / "got").read_text().splitlines()
    assert KEY not in "\n".join(got) and "docker.sock" not in "\n".join(got) and "--privileged" not in got
    [copy] = temp.glob("copy.*")
    pairs = list(zip(got, got[1:], strict=False))
    epoch = _git(repo, "log", "-1", "--format=%ct").strip()
    assert [b for a, b in pairs if a == "-v"] == [f"{copy}:/work", f"{temp}/out:/out", "/runner/step:/step.sh:ro"]
    assert [b for a, b in pairs[:-2] if a == "-e"] == [
        "HOME=/tmp", "CI=true", "GITHUB_WORKSPACE=/work", f"SOURCE_DATE_EPOCH={epoch}",
    ]
    assert ("--cap-drop", "ALL") in pairs and ("--security-opt", "no-new-privileges") in pairs
    assert ("-w", "/work/ts") in pairs and ("--user", f"{os.getuid()}:{os.getgid()}") in pairs
    assert got[-3:] == ["bash", "-e", "/step.sh"]
    assert re.fullmatch(r"node:20-slim@sha256:[0-9a-f]{64}", got[-4])
    assert (copy / "ts/generated.ts").exists() and not (copy / ".git").exists()


@pytest.mark.parametrize("case", ["right", "missing", "one more", "hidden", "a link", "a folder", "too large"])
def test_only_the_expected_files_are_taken_from_the_container(case: str, tmp_path: Path) -> None:
    out = tmp_path / "out"
    out.mkdir()
    (out / "a.whl").write_bytes(b"wheel")
    if case != "missing":
        (out / "b.tar.gz").write_bytes(b"sdist" if case != "too large" else b"x" * 5_000_001)
    if case in ("one more", "hidden"):
        (out / (".npmrc" if case == "hidden" else "c")).write_bytes(b"x")
    if case in ("a link", "a folder"):
        (out / "b.tar.gz").unlink()
        (out / "b.tar.gz").symlink_to("/etc/hosts") if case == "a link" else (out / "b.tar.gz").mkdir()
    output = tmp_path / "output"
    env = {"PATH": os.environ["PATH"], "RUNNER_TEMP": str(tmp_path), "GITHUB_OUTPUT": str(output)}
    command = [str(REPO / "scripts/take_built.sh"), str(tmp_path / "taken"), "a.whl", "b.tar.gz"]
    r = subprocess.run(command, env=env, capture_output=True, text=True)
    if case != "right":
        assert r.returncode != 0 and not output.exists() and "Nothing was handed over" in r.stdout
        return
    assert r.returncode == 0, _said(r)
    assert {f.name: f.read_bytes() for f in (tmp_path / "taken").iterdir()} == {"a.whl": b"wheel", "b.tar.gz": b"sdist"}
    assert output.read_text() == f"sha256={_set_hash(tmp_path / 'taken')}\n"


@pytest.mark.parametrize(("tag", "python"), [("1.2.3", "1.2.3"), ("1.3.0-rc.1", "1.3.0rc1")])
def test_the_files_are_taken_by_the_tags_version(tag: str, python: str, tmp_path: Path) -> None:
    (tmp_path / "scripts").mkdir()
    take = tmp_path / "scripts/take_built.sh"
    take.write_text(f'#!/bin/bash\necho "$*" >> {tmp_path}/took\n')
    take.chmod(0o755)
    env = {"PATH": os.environ["PATH"], "GITHUB_REF_NAME": f"v{tag}"}
    for job, step in (("npm-build", "take the tarball"), ("python-build", "take the wheel")):
        subprocess.run(["bash", "-ec", _step(job, step)["run"]], env=env, cwd=tmp_path, check=True)
    assert (tmp_path / "took").read_text().splitlines() == [
        f"/tmp/packed zer07labs-seam-sdk-{tag}.tgz",
        f"/tmp/dist seam_sdk-{python}-py3-none-any.whl seam_sdk-{python}.tar.gz",
    ]


def test_the_verifier_jobs_use_one_fixed_toolchain() -> None:
    used = [s["with"]["toolchain"] for j in ("verify-build", "publish-verify") for s in _steps(j) if "rust-toolchain@" in s.get("uses", "")]
    assert len(used) == 2 and used[0] == used[1] and re.fullmatch(r"1\.\d+\.\d+", used[0])


def test_what_was_built_is_handed_over_by_exact_key_and_hash() -> None:
    jobs = yaml.safe_load(PUBLISH.read_text())["jobs"]
    for build, upload in (("npm-build", "npm"), ("python-build", "python")):
        save, looked_up = (s["with"] for s in jobs[build]["steps"][-2:])
        assert looked_up == {**save, "lookup-only": True, "fail-on-cache-miss": True}
        assert "github.run_id" in save["key"] and "github.run_attempt" in save["key"]
        assert jobs[build]["outputs"]["key"] == save["key"]
        [restore] = [s["with"] for s in jobs[upload]["steps"] if "/cache/restore@" in s.get("uses", "")]
        key = f"${{{{ needs.{build}.outputs.key }}}}"
        assert restore == {"path": save["path"], "key": key, "fail-on-cache-miss": True}
        assert jobs[upload]["needs"] == ["npm-build", "python-build", "upload-ready"]
        assert jobs[build]["needs"] == ["version-check", "ci-green"]
        ready = [s["with"] for s in jobs["upload-ready"]["steps"] if "/cache/restore@" in s.get("uses", "")]
        assert restore in ready
        for job in (build, "upload-ready", upload):  # one cache store: GitHub's
            assert jobs[job]["runs-on"] == "ubuntu-24.04" and "blacksmith" not in str(jobs[job]).lower()


def test_every_job_that_has_a_secret_uses_pinned_actions_and_keeps_no_credential() -> None:
    jobs = yaml.safe_load(PUBLISH.read_text())["jobs"]
    held = {job: spec for job, spec in jobs.items() if "secrets." in str(spec)}
    assert {"npm-build", "python-build", "npm", "python", "publish-verify", "registry-fetch", "promote-partner"} == set(held)
    for job, spec in held.items():
        for step in spec["steps"]:
            if "uses" in step:
                assert re.search(r"@[0-9a-f]{40}$", step["uses"]), f"{job}: {step['uses']} is not pinned"
            if "/checkout@" in step.get("uses", ""):
                assert step["with"]["persist-credentials"] is False, job


def test_the_files_that_are_uploaded_are_the_ones_that_were_checked() -> None:
    jobs = yaml.safe_load(PUBLISH.read_text())["jobs"]
    package = ("verify-build", "cargo package")
    again = ("publish-verify", "pack it again")
    npm, wheel = ("npm-build", "take the tarball"), ("python-build", "take the wheel")
    for built, done, step in ((npm, "pack", UPLOAD_NPM), (wheel, "build", UPLOAD_WHEEL), (package, "package", again)):
        assert _step(*built)["id"] == done
        assert jobs[built[0]]["outputs"]["sha256"] == f"${{{{ steps.{done}.outputs.sha256 }}}}"
        assert _step(*step)["env"]["SHA256"] == f"${{{{ needs.{built[0]}.outputs.sha256 }}}}"
        ends = 'echo "sha256=${SHA%% *}" >> "$GITHUB_OUTPUT"' if done == "package" else ""
        assert _step(*built)["run"].rstrip().endswith(ends)
        assert ends or "./scripts/take_built.sh /tmp/" in _step(*built)["run"]
    assert "cargo package --locked\n" in _step(*package)["run"]
    assert jobs["publish-verify"]["needs"] == ["verify-build"]


@pytest.mark.parametrize("same", [True, False])
def test_the_verifier_is_packed_again_and_compared(same: bool, tmp_path: Path) -> None:
    cargo = tmp_path / "cargo"
    cargo.write_text(
        f'#!/bin/bash\necho "$*" >> {tmp_path}/ran\nmkdir -p target/package\nprintf crate > target/package/v.crate\n'
    )
    cargo.chmod(0o755)
    sha = hashlib.sha256(b"crate" if same else b"another").hexdigest()
    env = {"PATH": f"{tmp_path}:{os.environ['PATH']}", "SHA256": sha}
    script = _step("publish-verify", "pack it again")["run"]
    r = subprocess.run(["bash", "-c", script], env=env, cwd=tmp_path, capture_output=True, text=True)
    assert (tmp_path / "ran").read_text() == "package --no-verify --locked\n"
    assert (r.returncode == 0) == same and ("Nothing was uploaded" in r.stdout) != same


class _TakesNpm(http.server.BaseHTTPRequestHandler):
    def do_PUT(self) -> None:
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        good = self.headers.get("Authorization") == f"Bearer {KEY}"
        if good:
            self.server.taken.append((self.path, body))  # type: ignore[attr-defined]
        self._answer(201 if good else 401)

    def do_GET(self) -> None:
        self._answer(404)

    def _answer(self, code: int) -> None:
        self.send_response(code)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"{}")

    def log_message(self, *args: object) -> None: ...


@pytest.mark.parametrize(
    ("version", "case"),
    [(SDK_VERSION, "right"), ("1.2.3-rc.1", "right"), (SDK_VERSION, "changed"), (SDK_VERSION, "no key")],
)
def test_the_npm_upload_sends_the_checked_tarball_under_the_right_tag(
    version: str, case: str, tmp_path: Path
) -> None:
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), _TakesNpm) as registry:
        registry.taken = []  # type: ignore[attr-defined]
        threading.Thread(target=registry.serve_forever, daemon=True).start()
        address = f"127.0.0.1:{registry.server_port}"
        src = tmp_path / "src"
        src.mkdir()
        hook = f"touch {tmp_path}/script-ran"
        package = {
            "name": "@zer07labs/seam-sdk",
            "version": version,
            "scripts": {name: hook for name in ("prepublishOnly", "publish", "postpublish")},
            "publishConfig": {"registry": f"http://{address}/", "access": "restricted"},
        }
        (src / "package.json").write_text(json.dumps(package))
        (tmp_path / "packed").mkdir()
        pack = ["npm", "pack", "--silent", "--ignore-scripts", "--pack-destination", str(tmp_path / "packed")]
        subprocess.run(pack, cwd=src, check=True, capture_output=True)
        [tarball] = (tmp_path / "packed").iterdir()
        checked, sha = tarball.read_bytes(), _set_hash(tmp_path / "packed")
        if case == "changed":
            tarball.write_bytes(checked + b"x")
        assert _step(*UPLOAD_NPM)["run"] == "./scripts/npm_upload.sh /tmp/packed"
        script = NPM_UPLOAD.read_text()
        for old, new in (
            ("https://npm.cloudsmith.io/zer07labs/internal", f"http://{address}"),
            ("npm.cloudsmith.io/zer07labs/internal", address),
            ("/tmp/", f"{tmp_path}/"),
        ):
            assert old in script
            script = script.replace(old, new)
        env = {
            "PATH": os.environ["PATH"],
            "HOME": str(tmp_path),
            "GITHUB_REF_NAME": f"v{version}",
            "SHA256": sha,
            "CLOUDSMITH_API_KEY": "" if case == "no key" else KEY,
        }
        run = ["bash", "-c", script, "npm_upload.sh", str(tmp_path / "packed")]
        r = subprocess.run(run, env=env, cwd=tmp_path, capture_output=True, text=True)
        registry.shutdown()
    if case != "right":
        assert r.returncode != 0 and registry.taken == [] and "Nothing was uploaded" in r.stdout  # type: ignore[attr-defined]
        return
    assert r.returncode == 0, _said(r)
    [(path, body)] = registry.taken  # type: ignore[attr-defined]
    assert path == "/@zer07labs%2fseam-sdk"
    assert body["dist-tags"] == {"next" if "-" in version else "latest": version}
    [sent] = body["_attachments"].values()
    assert base64.b64decode(sent["data"]) == checked
    assert not (tmp_path / "script-ran").exists() and not (tmp_path / "npmpublish").exists()
    assert KEY not in _said(r) and _files_with_the_key(tmp_path) == []


class _Packages(http.server.BaseHTTPRequestHandler):
    """Cloudsmith's package list: `server.has` is [(filename, sha256)], `server.answers` what to say first: a code
    or a body. A 302 leads to an address that must never be asked."""

    def do_GET(self) -> None:
        server: Any = self.server
        query = parse_qs(urlsplit(self.path).query)["query"][0]
        server.asked.append(query)
        code, said = 200, None
        if self.path.startswith("/elsewhere"):
            server.led_away.append(self.headers.get("X-Api-Key"))
        elif server.answers:
            code = server.answers.pop(0)
            if not isinstance(code, int):
                code, said = 200, code
        if self.headers.get("X-Api-Key") != "read-key":
            code = 401
        rows = [{"filename": name, "checksum_sha256": sha} for name, sha in server.has]
        body = json.dumps(rows if said is None else said).encode() if code == 200 else b"{}"
        self.send_response(code)
        if code == 302:
            self.send_header("Location", f"http://127.0.0.1:{server.server_port}/elsewhere?query=x")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args: object) -> None: ...


WHEEL, SDIST = "seam_sdk-1.2.3-py3-none-any.whl", "seam_sdk-1.2.3.tar.gz"


class _Python:
    """The python job's two last steps, run as the runner does, with a twine that adds to the package list."""

    def __init__(self, root: Path, server: Any) -> None:
        self.root, self.server, self.dist = root, server, root / "dist"
        server.has, server.answers, server.asked, server.led_away = [], [], [], []
        (root / "python/dist").mkdir(parents=True)
        (root / "python/dist" / WHEEL).write_bytes(b"wheel")
        (root / "python/dist" / SDIST).write_bytes(b"sdist")
        twine = root / "twine/bin/twine"
        twine.parent.mkdir(parents=True)
        twine.write_text(
            f"""#!/bin/bash
echo "$TWINE_USERNAME $TWINE_PASSWORD" >> {root}/login
for f in "${{@:5}}"; do
  [ -e {root}/stop-before-sdist ] && [[ "$f" == *.tar.gz ]] && exit 1
  echo "$(basename "$f") $(sha256sum < "$f" | cut -d' ' -f1) ${{*:1:4}}" >> {root}/sent
done
"""
        )
        twine.chmod(0o755)
        shutil.move(root / "python/dist", self.dist)
        self.checked = _set_hash(self.dist)

    def _run(self, script: str, cwd: Path, **env: str) -> dict[str, str]:
        out = self.root / "output"
        out.write_text("")
        env = {"PATH": os.environ["PATH"], "GITHUB_OUTPUT": str(out), **env}
        script = script.replace("/tmp/", f"{self.root}/")
        self.last = subprocess.run(["bash", "-ec", script], env=env, cwd=cwd, capture_output=True, text=True)
        return dict(ln.split("=", 1) for ln in out.read_text().splitlines())

    def job(self, read_key: str = "read-key", key: str = KEY) -> bool:
        address = f"http://127.0.0.1:{self.server.server_port}/"
        check = _step("python", "the files are the ones")
        assert check["env"] == {"SHA256": "${{ needs.python-build.outputs.sha256 }}"}
        names = _step_names("python")
        order = [_step("python", n)["name"] for n in ("the files are the ones", "leave out what", "upload the checked")]
        assert [n for n in names if n in order] == order
        self._run(check["run"], self.root, SHA256=self.checked)
        if self.last.returncode != 0:
            return False
        left = _step("python", "leave out what")
        assert left["id"] == "left" and left["env"] == {"CLOUDSMITH_API_KEY": "${{ secrets.CLOUDSMITH_API_KEY }}"}
        script = left["run"].replace("python scripts/", f"{sys.executable} {REPO}/scripts/")
        got = self._run(script, self.root, CLOUDSMITH_API_KEY=read_key, PACKAGES_API=address, INTERVAL="0")
        if self.last.returncode != 0:
            return False
        upload = _step(*UPLOAD_WHEEL)
        assert upload["if"] == "steps.left.outputs.files != ''"
        assert upload["env"]["FILES"] == "${{ steps.left.outputs.files }}"
        if got["files"]:
            self._run(upload["run"], self.root, CLOUDSMITH_API_KEY=key, SHA256=self.checked, FILES=got["files"])
        for name, sha, *_ in self.sent():
            if (name, sha) not in self.server.has:
                self.server.has.append((name, sha))
        return self.last.returncode == 0

    def sent(self) -> list[list[str]]:
        file = self.root / "sent"
        return [ln.split(" ", 2) for ln in file.read_text().splitlines()] if file.exists() else []


@pytest.fixture
def python_job(tmp_path: Path) -> Iterator[_Python]:
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Packages) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        yield _Python(tmp_path, server)
        server.shutdown()


def test_the_wheel_upload_sends_the_checked_files(python_job: _Python) -> None:
    assert python_job.job(), _said(python_job.last)
    how = "upload --non-interactive --repository-url https://python.cloudsmith.io/zer07labs/internal/"
    shas = [hashlib.sha256(b).hexdigest() for b in (b"wheel", b"sdist")]
    assert python_job.sent() == [[WHEEL, shas[0], how], [SDIST, shas[1], how]]
    assert (python_job.root / "login").read_text() == f"token {KEY}\n"
    assert python_job.server.asked == ["name:^seam-sdk$ AND version:^1.2.3$ AND format:python"]


@pytest.mark.parametrize("case", ["changed", "one more file", "no key"])
def test_a_file_that_was_not_checked_is_not_uploaded(case: str, python_job: _Python) -> None:
    if case == "changed":
        (python_job.dist / WHEEL).write_bytes(b"another")
    if case == "one more file":
        (python_job.dist / "seam_sdk-1.2.3-py2-none-any.whl").write_bytes(b"unchecked")
    assert not python_job.job(key="" if case == "no key" else KEY)
    assert python_job.sent() == [] and "Nothing was uploaded" in _said(python_job.last)


def test_files_of_another_release_are_not_taken_for_this_one(python_job: _Python) -> None:
    """Both are in Cloudsmith already, so without the check this would pass and upload nothing."""
    for f in list(python_job.dist.iterdir()):
        f.rename(f.with_name(f.name.replace("1.2.3", "1.2.2")))
    python_job.server.has = [
        (f.name, hashlib.sha256(f.read_bytes()).hexdigest()) for f in python_job.dist.iterdir()
    ]
    assert not python_job.job() and python_job.server.asked == []
    assert "not the files that python-build checked" in _said(python_job.last)


@pytest.mark.parametrize("case", ["changed", "no key"])
def test_the_step_with_the_key_checks_the_files_itself(case: str, python_job: _Python) -> None:
    if case == "changed":
        (python_job.dist / WHEEL).write_bytes(b"another")
    files = f"{python_job.dist / WHEEL} {python_job.dist / SDIST}"
    key = "" if case == "no key" else KEY
    script = _step(*UPLOAD_WHEEL)["run"]
    python_job._run(script, python_job.root, CLOUDSMITH_API_KEY=key, SHA256=python_job.checked, FILES=files)
    assert python_job.last.returncode != 0 and python_job.sent() == []
    assert "Nothing was uploaded" in _said(python_job.last)


def test_an_upload_that_stopped_halfway_is_finished_by_the_second_run(python_job: _Python) -> None:
    stop = python_job.root / "stop-before-sdist"
    stop.touch()
    assert not python_job.job()
    assert [name for name, *_ in python_job.sent()] == [WHEEL]
    stop.unlink()
    assert python_job.job(), _said(python_job.last)
    assert [name for name, *_ in python_job.sent()] == [WHEEL, SDIST], "each file once"
    # and a third run has nothing to do
    assert python_job.job() and len(python_job.sent()) == 2


def test_a_file_that_is_there_with_other_content_is_a_refusal(python_job: _Python) -> None:
    python_job.server.has = [(WHEEL, "0" * 64)]
    assert not python_job.job() and python_job.sent() == []
    assert f"Cloudsmith has another {WHEEL}" in _said(python_job.last)


def test_a_file_cloudsmith_is_still_reading_is_waited_for(python_job: _Python) -> None:
    python_job.server.has = [(WHEEL, None)]
    assert not python_job.job() and python_job.sent() == []
    assert "Run this job again" in _said(python_job.last)


@pytest.mark.parametrize(
    ("answers", "read_key", "goes_on", "asks"),
    [
        ([503], "read-key", True, 2),
        ([503] * 3, "read-key", False, 3),
        ([302] * 3, "read-key", False, 3),
        ([{}] * 3, "read-key", False, 3),
        ([""] * 3, "read-key", False, 3),
        ([[{"filename": "x", "checksum_sha256": "y"}] * 100] * 3, "read-key", False, 3),
        ([], "wrong", False, 1),
        ([], "", False, 0),
    ],
)
def test_no_answer_about_the_files_is_a_refusal(
    answers: list, read_key: str, goes_on: bool, asks: int, python_job: _Python
) -> None:
    python_job.server.answers = answers
    assert python_job.job(read_key=read_key) == goes_on
    assert python_job.server.led_away == [], "the key went to another address"
    assert len(python_job.server.asked) == asks and bool(python_job.sent()) == goes_on
    assert goes_on or "Nothing was uploaded" in _said(python_job.last)


@pytest.mark.parametrize("key", [KEY, ""])
def test_the_verifier_upload_gives_cargo_the_key_and_builds_nothing(key: str, tmp_path: Path) -> None:
    cargo = tmp_path / "cargo"
    cargo.write_text(f'#!/bin/bash\necho "$CARGO_REGISTRIES_ZER07LABS_TOKEN $*" > {tmp_path}/cargo-got\n')
    cargo.chmod(0o755)
    step = _step("publish-verify", "publish to Cloudsmith")
    assert step["env"] == {"KEY": "${{ secrets.CLOUDSMITH_PUBLISH_API_KEY }}"}
    env = {"PATH": f"{tmp_path}:{os.environ['PATH']}", "KEY": key}
    r = subprocess.run(["bash", "-c", step["run"]], env=env, capture_output=True, text=True)
    got = tmp_path / "cargo-got"
    if not key:
        assert r.returncode != 0 and not got.exists() and "Nothing was uploaded" in r.stdout
        return
    assert r.returncode == 0 and KEY not in _said(r), _said(r)
    # Cloudsmith answers 401 to a key without the literal "Bearer ".
    assert got.read_text() == f"Bearer {KEY} publish --no-verify --locked --registry zer07labs\n"
