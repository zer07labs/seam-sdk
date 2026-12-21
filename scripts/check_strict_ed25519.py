#!/usr/bin/env python3
"""Every Ed25519 check in the shipped code goes through one strict helper per language.

A plain RFC 8032 verify lets a small-order public key accept one fixed signature over any message. The
runtime checks with dalek's `verify_strict`, which refuses such a key, so a plain call here would call a
record verified that the runtime refuses. Each language therefore has ONE helper that makes the library
call, and this script fails on a library call anywhere else. Tests and generated stubs are not read.

It lists what it knows is something else (the P-256 checks) and refuses every other verify call, so a
new spelling fails the check instead of passing unseen.

Exit 0: each language makes the call exactly once, in its helper. Exit 1: it does not. Exit 2: a source
folder or a helper is missing, so nothing was established.

Usage: python scripts/check_strict_ed25519.py [ROOT]
"""

from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import NamedTuple

# A helper is short; its library call stands within this many lines of its signature.
HELPER_LINES = 16


class Language(NamedTuple):
    name: str
    folder: str
    suffix: str
    skip: tuple[
        str, ...
    ]  # path parts or file endings that are not shipped, hand-written code
    helper: str  # the helper's signature
    strict: str  # what the call inside the helper must look like
    verify: str  # any verify call
    other: str  # verify calls of another algorithm


_JVM = r"\.verifySignature\s*\(|\.verify\s*\(|\bgetInstance\s*\(\s*\"Ed"
_JVM_P256 = r"\.verifySignature\(sha256\(signed\), r, s\)"

LANGUAGES = (
    Language(
        "Rust",
        "verify/src",
        ".rs",
        (),
        r"\bfn ed25519_verify_strict\(",
        r"\bvk\.verify_strict\(",
        r"\bVerifier\b|\.verify(?:_strict|_prehashed|_batch)?\s*\(|::verify\w*\s*\(|\bverify_batch\b|\braw_verify\w*",
        r"::verify_(?!strict|batch|prehashed)\w+\s*\(",
    ),
    Language(
        "TypeScript",
        "ts/src",
        ".ts",
        (),
        r"\bfunction ed25519VerifyStrict\(",
        r"\bed25519\.verify\(sig, msg, pk, \{ zip215: false \}\)",
        r"\.verify(?:Async)?\s*\(|\bcreateVerify\b|\bverify\s*\}\s*=\s*ed25519",
        r"\bp256\.verify\(",
    ),
    Language(
        "Go",
        "go",
        ".go",
        ("gen", "_test.go"),
        r"\bfunc ed25519VerifyStrict\(",
        r"\bed25519\.Verify\(",
        r"\.Verify(?:WithOptions)?\b|\w+\s+\"crypto/ed25519\"",
        r"\becdsa\.Verify\(",
    ),
    Language(
        "Java",
        "java/src/main",
        ".java",
        (),
        r"\bboolean ed25519VerifyStrict\(",
        r"\bverifier\.verifySignature\(sig\)",
        _JVM,
        _JVM_P256,
    ),
    Language(
        "Kotlin",
        "kotlin/src/main",
        ".kt",
        (),
        r"\bfun ed25519VerifyStrict\(",
        r"\bverifier\.verifySignature\(sig\)",
        _JVM,
        _JVM_P256,
    ),
    Language(
        "Python",
        "python/seam_sdk",
        ".py",
        ("_gen",),
        r"\bdef _ed25519_verify_strict\(",
        r"\bEd25519PublicKey\.from_public_bytes\(pub\)\.verify\(sig, msg\)",
        r"\.verify\s*\(",
        r"\.verify\(encode_dss_signature\(",
    ),
)

_RUST_TESTS = re.compile(
    r"^#\[cfg\(test\)\]\n(?:#\[[^\n]*\]\n)*mod \w+ \{\n.*?^\}", re.M | re.S
)
_COMMENT = re.compile(r"^\s*(?://|/\*|\*|#(?!\[)).*$", re.M)


def _blank(match: re.Match[str]) -> str:
    return "\n" * match.group().count("\n")


def _code(lang: Language, path: Path) -> list[str]:
    """The file's lines, with whole-line comments and Rust test modules emptied (line numbers stay)."""
    text = path.read_text(encoding="utf-8")
    if lang.name == "Rust":
        text = _RUST_TESTS.sub(_blank, text)
    return _COMMENT.sub("", text).split("\n")


def check(lang: Language, root: Path) -> tuple[list[str], list[str]]:
    """``(faults, unknowns)`` of one language: a call out of place, and a check that read nothing."""
    base = root / lang.folder
    files = [
        p
        for p in sorted(base.rglob(f"*{lang.suffix}"))
        if not any(
            s in p.relative_to(base).parts or p.name.endswith(s) for s in lang.skip
        )
    ]
    helpers: list[tuple[Path, int]] = []
    calls: list[tuple[Path, int, str]] = []
    for path in files:
        for n, line in enumerate(_code(lang, path), 1):
            if re.search(lang.helper, line):
                helpers.append((path, n))
            if re.search(lang.verify, re.sub(lang.other, "", line)):
                calls.append((path, n, line.strip()))
    if len(helpers) != 1:
        return [], [
            f"{lang.name}: {len(helpers)} strict helpers under {lang.folder}, expected 1"
        ]
    where, start = helpers[0]
    inside = [
        c for c in calls if c[0] == where and start <= c[1] < start + HELPER_LINES
    ]
    faults = [
        f"{p.relative_to(root)}:{n}: an Ed25519 verify outside the strict helper: {line}"
        for p, n, line in calls
        if (p, n, line) not in inside
    ]
    if len(inside) != 1 or not re.search(lang.strict, inside[0][2]):
        faults.append(
            f"{where.relative_to(root)}:{start}: the strict helper must make exactly one library call, "
            f"the strict one; found {[c[2] for c in inside]}"
        )
    return faults, []


def main(argv: list[str]) -> int:
    root = Path(argv[1]) if len(argv) > 1 else Path(__file__).resolve().parents[1]
    faults: list[str] = []
    unknowns: list[str] = []
    for lang in LANGUAGES:
        f, u = check(lang, root)
        faults += f
        unknowns += u
    for line in faults + unknowns:
        print(line, file=sys.stderr)
    if faults:
        return 1
    if unknowns:
        return 2
    print(f"ok: one strict Ed25519 verify in each of {len(LANGUAGES)} languages")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
