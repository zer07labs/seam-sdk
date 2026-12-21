"""`check_strict_ed25519.py` fires on a plain Ed25519 verify outside the helper, in every language.

Drives the real script over a scratch copy of the shipped sources, so what is proved is its exit code.

Run: `python -m pytest scripts/test_strict_ed25519_gate.py -q`
"""

from __future__ import annotations

import importlib.util
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "scripts" / "check_strict_ed25519.py"
FOLDERS = (
    "verify/src",
    "ts/src",
    "go",
    "java/src/main",
    "kotlin/src/main",
    "python/seam_sdk",
)
JAVA = "java/src/main/java/com/zer07labs/seam/"
KOTLIN = "kotlin/src/main/kotlin/com/zer07labs/seam/"


def _run(root: Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(SCRIPT), str(root)], capture_output=True, text=True
    )


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    skip = shutil.ignore_patterns("gen", "_gen", "__pycache__", "node_modules")
    for folder in FOLDERS:
        shutil.copytree(REPO / folder, tmp_path / folder, ignore=skip)
    return tmp_path


def test_the_shipped_sources_pass():
    done = _run(REPO)
    assert done.returncode == 0, done.stderr


PLAIN = [
    ("verify/src/wire.rs", "fn f() { vk.verify(msg, &sig).is_ok() }"),
    ("verify/src/wire.rs", "use ed25519_dalek::Verifier;"),
    ("verify/src/wire.rs", "fn f() { vk.verify_strict(msg, &sig).is_ok() }"),
    ("verify/src/wire.rs", "fn f() { VerifyingKey::verify(&vk, msg, &sig) }"),
    ("ts/src/ids.ts", "const ok = ed25519.verify(sig, msg, pk);"),
    ("ts/src/ids.ts", "const ok = crypto.subtle.verify('Ed25519', k, s, m);"),
    ("ts/src/ids.ts", "const { verify } = ed25519;"),
    ("go/ids/ids.go", "var ok = ed25519.Verify(pub, msg, sig)"),
    ("go/ids/ids.go", "var check = ed25519.Verify"),
    ("go/ids/ids.go", 'import ed "crypto/ed25519"'),
    (JAVA + "Refusals.java", "boolean f() { return v.verifySignature(sig); }"),
    (JAVA + "Refusals.java", 'Object s = Signature.getInstance("Ed25519");'),
    (KOTLIN + "Refusals.kt", "val ok = v.verifySignature(decode(sig))"),
    ("python/seam_sdk/ids.py", "Ed25519PublicKey.from_public_bytes(p).verify(s, m)"),
]


@pytest.mark.parametrize(("path", "line"), PLAIN)
def test_a_plain_verify_outside_the_helper_fails(tree: Path, path: str, line: str):
    file = tree / path
    before = file.read_text(encoding="utf-8")
    file.write_text(before.rstrip("\n") + "\n" + line + "\n", encoding="utf-8")
    done = _run(tree)
    assert done.returncode == 1
    assert path in done.stderr


WEAKER = [
    ("verify/src/verify.rs", "vk.verify_strict(msg", "vk.verify(msg"),
    ("ts/src/crypto.ts", "pk, { zip215: false })", "pk)"),
]


@pytest.mark.parametrize(("path", "strict", "plain"), WEAKER)
def test_a_helper_that_lost_its_strictness_fails(
    tree: Path, path: str, strict: str, plain: str
):
    file = tree / path
    before = file.read_text(encoding="utf-8")
    assert before.count(strict) == 1
    file.write_text(before.replace(strict, plain), encoding="utf-8")
    assert _run(tree).returncode == 1


def test_a_missing_source_folder_is_no_pass(tree: Path):
    shutil.rmtree(tree / "kotlin")
    done = _run(tree)
    assert done.returncode == 2
    assert "Kotlin: 0 strict helpers" in done.stderr


def test_a_test_module_and_a_comment_are_not_read(tree: Path):
    file = tree / "verify/src/wire.rs"
    text = file.read_text(encoding="utf-8")
    extra = "\n// vk.verify(msg, &sig)\n#[cfg(test)]\nmod plain {\n    fn f() { vk.verify(m, &s) }\n}\n"
    file.write_text(text + extra, encoding="utf-8")
    done = _run(tree)
    assert done.returncode == 0, done.stderr


def test_many_attributes_before_no_module_read_in_linear_time():
    # CodeQL (py/redos): `(?:#\[.*\]\n)*` under re.S could take each attribute line two ways.
    spec = importlib.util.spec_from_file_location("check_strict_ed25519", SCRIPT)
    gate = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gate)
    text = "#[cfg(test)]\n" + "#[a]\n" * 40 + "fn f() {}\n"
    done = subprocess.run(
        [
            sys.executable,
            "-c",
            "import sys, check_strict_ed25519 as g; g._RUST_TESTS.sub(g._blank, sys.argv[1])",
            text,
        ],
        cwd=SCRIPT.parent,
        timeout=10,
        capture_output=True,
    )
    assert done.returncode == 0, done.stderr
    assert gate._RUST_TESTS.sub(gate._blank, text) == text


def test_ci_runs_the_check_and_this_file():
    ci = yaml.safe_load((REPO / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
    runs = [s.get("run", "") for s in ci["jobs"]["workflow-guards"]["steps"]]
    assert "python scripts/check_strict_ed25519.py" in runs
    assert "python -m pytest scripts/test_strict_ed25519_gate.py -q" in runs
