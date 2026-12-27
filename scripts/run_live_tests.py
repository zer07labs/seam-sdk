#!/usr/bin/env python3
"""Run a live test suite and say what failed, without showing what the server said.

The suites start a server whose output is not public, and that output also ends up in their failure
messages. So nothing a suite prints is shown here. What is shown comes from its JUnit report: how many
tests ran, the names of those that failed, the lines of our own test files, and how to run it yourself.

Usage: run_live_tests.py <name> -- <command...>
In the command, the word JUNIT_XML is replaced by the path the report must be written to.
Exit 0 only if the command succeeded and its report shows a passed test and no failed one.
"""

from __future__ import annotations

import re
import shlex
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

#: A line in one of our test files, as pytest and node write it. Nothing else is taken from a message.
WHERE = re.compile(r"\btests/(\w[\w.]*\.(?:py|ts)):(\d{1,6})\b")

#: The options that write the report. On a developer's machine the output belongs on the screen.
REPORT = re.compile(r"--(junitxml|test-reporter|test-reporter-destination)=")


def plain(name: str) -> str:
    """A test's name on one line, so that it cannot be read as a workflow command."""
    return re.sub(r"[^\x20-\x7e]", "?", name).replace("::", ": :")[:200]


def main(argv: list[str]) -> int:
    if len(argv) < 3 or argv[1] != "--":
        print(__doc__, file=sys.stderr)
        return 2
    suite, command = argv[0], argv[2:]
    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp) / "report.xml"
        with open(Path(tmp) / "output", "wb") as output:
            code = subprocess.run(
                [a.replace("JUNIT_XML", str(report)) for a in command],
                stdin=subprocess.DEVNULL,
                stdout=output,
                stderr=subprocess.STDOUT,
            ).returncode
        try:
            cases = list(ET.parse(report).getroot().iter("testcase"))
        except (OSError, ET.ParseError):
            cases = []

    failed, skipped = [], 0
    for case in cases:
        bad = [e for e in case if e.tag in ("failure", "error")]
        if bad:
            text = " ".join(f"{e.get('message', '')} {e.text or ''}" for e in bad)
            lines = dict.fromkeys(
                f"tests/{f}:{n}" for f, n in WHERE.findall(text) if Path("tests", f).is_file()
            )
            failed.append((plain(case.get("name", "?")), list(lines)[:5]))
        elif case.find("skipped") is not None:
            skipped += 1
    passed = len(cases) - len(failed) - skipped
    print(f"{suite}: {passed} passed, {len(failed)} failed, {skipped} skipped")
    if code == 0 and passed and not failed:
        return 0

    for name, lines in failed:
        print(f"::error::{suite}: {name} failed {'(' + ', '.join(lines) + ')' if lines else ''}")
    if not cases:
        print(f"::error::{suite} ended with exit code {code} before it reported a test.")
    elif not failed:
        print(f"::error::{suite} ended with exit code {code}; no test failed and {passed} passed.")
    print("The suite's own output is not shown, because it holds the server's. To see it, build seam-server")
    print(f"from seam-runtime's main, set SEAM_GRPC_BIN to it, and run in {Path.cwd().name}/:")
    print(f"  {shlex.join(a for a in command if not REPORT.match(a))}")
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
