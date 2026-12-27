"""The live job shows nothing of what the server says, and still tells a developer what to do.

This repository's logs and artifacts are public, and the server the live suites start is not. These run
the job's own steps against a server and suites that say MARK everywhere they can.

Run: `python -m pytest scripts/test_live_output_gate.py -q`
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[1]
RUNNER = REPO / "scripts" / "run_live_tests.py"
MARK = "said-by-the-server"


def _steps() -> list[dict]:
    ci = yaml.safe_load((REPO / ".github" / "workflows" / "ci.yml").read_text())
    return ci["jobs"]["integration"]["steps"]


def _step(needle: str) -> dict:
    [step] = [s for s in _steps() if needle in s.get("name", "")]
    return step


# ── the suites ────────────────────────────────────────────────────────────────────────────────

PYTEST = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "--junitxml=JUNIT_XML"]
NODE = ["node", "--test", "--test-reporter=junit", "--test-reporter-destination=JUNIT_XML"]


def _suite(tmp: Path, name: str, text: str, command: list[str]) -> subprocess.CompletedProcess:
    (tmp / "tests").mkdir()
    (tmp / "tests" / name).write_text(text)
    return subprocess.run(
        [sys.executable, RUNNER, "the suite", "--", *command, f"tests/{name}"],
        cwd=tmp,
        capture_output=True,
        text=True,
    )


PY_FAILS = f"""
import sys
def test_ok(): pass
def test_reads_the_record():
    print("{MARK}"); print("{MARK}", file=sys.stderr)
    raise RuntimeError("it exited. Its own output:\\n{MARK} tests/other.py:7")
"""
JS_FAILS = f"""
const test = require("node:test");
test("ok", () => {{}});
test("reads the record", () => {{ console.log("{MARK}"); throw new Error("Its output:\\n{MARK}"); }});
"""


@pytest.mark.parametrize(
    ("name", "text", "command", "failed", "where"),
    [
        ("test_x.py", PY_FAILS, PYTEST, "test_reads_the_record", "tests/test_x.py:6"),
        ("x.test.js", JS_FAILS, NODE, "reads the record", ""),
    ],
    ids=["pytest", "node"],
)
def test_a_failed_test_is_named_and_nothing_else_is_shown(
    name: str, text: str, command: list[str], failed: str, where: str, tmp_path: Path
) -> None:
    r = _suite(tmp_path, name, text, command)
    said = r.stdout + r.stderr
    assert r.returncode == 1 and MARK not in said, said
    assert "1 passed, 1 failed" in said and failed in said and where in said
    assert "tests/other.py" not in said, "only our own test files are named"
    assert "SEAM_GRPC_BIN" in said and f"tests/{name}" in said, "it must say how to run it yourself"


def test_a_suite_that_dies_before_a_test_says_so(tmp_path: Path) -> None:
    r = _suite(tmp_path, "test_x.py", f"raise SystemExit('{MARK}')", PYTEST)
    said = r.stdout + r.stderr
    assert r.returncode == 1 and MARK not in said and "::error::" in said, said


@pytest.mark.parametrize(
    ("text", "code"),
    [
        ("def test_ok(): pass", 0),
        ("", 1),  # nothing collected
        ("import pytest\n@pytest.mark.skip\ndef test_no_server(): pass", 1),  # everything skipped
    ],
)
def test_only_a_suite_that_really_ran_passes(text: str, code: int, tmp_path: Path) -> None:
    r = _suite(tmp_path, "test_x.py", text, PYTEST)
    assert r.returncode == code, r.stdout + r.stderr


def test_a_command_that_fails_after_green_tests_is_a_failure(tmp_path: Path) -> None:
    (tmp_path / "conftest.py").write_text(
        "def pytest_sessionfinish(session): session.exitstatus = 3\n"
    )
    r = _suite(tmp_path, "test_x.py", "def test_ok(): pass", PYTEST)
    assert r.returncode == 1 and "exit code 3" in r.stdout


def test_a_test_name_cannot_give_the_runner_a_command(tmp_path: Path) -> None:
    text = "const test=require('node:test'); test('a\\n::warning::b', () => { throw 1; });"
    r = _suite(tmp_path, "x.test.js", text, NODE)
    assert "::warning::" not in r.stdout and r.returncode == 1


# ── the job ───────────────────────────────────────────────────────────────────────────────────


def test_the_live_suites_run_only_through_the_script() -> None:
    live = [s for s in _steps() if "SEAM_GRPC_BIN" in (s.get("env") or {})]
    assert len(live) == 2
    for step in live:
        code = [ln.strip() for ln in step["run"].splitlines() if ln.strip()[:1] != "#"]
        assert sum("run_live_tests.py" in ln for ln in code) == 1
        assert not any(ln.startswith(("pytest", "npm test", "node")) for ln in code)


def test_nothing_of_the_job_is_kept_or_dumped() -> None:
    for step in _steps():
        assert "upload-artifact" not in step.get("uses", ""), step
        assert "failure()" not in str(step.get("if", "")), step
        assert "cat " not in step.get("run", ""), step


def _smoke(tmp: Path, server: str) -> subprocess.CompletedProcess:
    binary = tmp / "seam-server"
    binary.write_text(f"#!{sys.executable}\nimport socket, sys, time\nprint('{MARK}', flush=True)\n{server}\n")
    binary.chmod(0o755)
    bin_dir = tmp / "bin"
    bin_dir.mkdir()
    (bin_dir / "sleep").write_text("#!/bin/bash\nexec /bin/sleep 0.05\n")
    (bin_dir / "sleep").chmod(0o755)
    env = {
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        "GITHUB_WORKSPACE": str(tmp),
        "RUNNER_TEMP": str(tmp),
    }
    script = _step("smoke")["run"]
    return subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True, timeout=60)


@pytest.mark.parametrize(
    ("server", "state"),
    [("sys.exit(7)", "ended with exit code 7"), ("time.sleep(60)", "is running but does not answer")],
)
def test_a_server_that_does_not_serve_is_reported_without_its_words(
    server: str, state: str, tmp_path: Path
) -> None:
    r = _smoke(tmp_path, server)
    said = r.stdout + r.stderr
    assert r.returncode == 1 and MARK not in said, said
    assert state in said and "on your machine" in said


def test_a_server_that_serves_passes_without_its_words(tmp_path: Path) -> None:
    serve = "s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('127.0.0.1', 8099)); s.listen(); time.sleep(60)"
    r = _smoke(tmp_path, serve)
    assert r.returncode == 0 and MARK not in r.stdout + r.stderr, r.stdout + r.stderr


@pytest.mark.parametrize(
    ("ldd", "ok"),
    [("echo libc.so.6", True), ("echo 'libx => not found'", False), ("exit 1", False)],
)
def test_the_image_step_does_not_run_or_describe_the_binary(ldd: str, ok: bool, tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    server = f"#!/bin/bash\necho {MARK}\n"
    (bin_dir / "docker").write_text(
        f"""#!/bin/bash
case "$1" in login) cat > /dev/null ;; create) echo cid ;;
  cp) printf '%s' '{server}' > "$3" ;; esac
"""
    )
    (bin_dir / "ldd").write_text(f"#!/bin/bash\n{ldd}\n")
    for f in bin_dir.iterdir():
        f.chmod(0o755)
    env = {
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        "GITHUB_WORKSPACE": str(tmp_path),
        "GH_TOKEN": "x",
        "IMAGE": "x",
    }
    step = _step("lift seam-server out")
    r = subprocess.run(["bash", "-c", step["run"]], env=env, capture_output=True, text=True)
    assert (r.returncode == 0) == ok and MARK not in r.stdout + r.stderr, r.stdout + r.stderr
    assert ("::error::" in r.stdout) != ok


def test_a_build_from_source_that_fails_shows_none_of_it(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name in ("sudo", "rustup"):
        (bin_dir / name).write_text("#!/bin/bash\n")
    (bin_dir / "cargo").write_text(f"#!/bin/bash\necho {MARK}; echo {MARK} >&2; exit 101\n")
    for f in bin_dir.iterdir():
        f.chmod(0o755)
    env = {
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        "GITHUB_WORKSPACE": str(tmp_path),
        "RUNNER_TEMP": str(tmp_path),
    }
    run = _step("build seam-server from source")["run"]
    r = subprocess.run(["bash", "-c", run], env=env, capture_output=True, text=True, cwd=tmp_path)
    assert r.returncode != 0 and MARK not in r.stdout + r.stderr
    assert "::error::" in r.stdout
