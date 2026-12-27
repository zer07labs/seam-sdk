"""No SDK release without the runtime's crate of that version in Cloudsmith.

Runs scripts/check_runtime_crate.py against an index that answers as Cloudsmith's does: 401 without the
key, 404 for a crate it does not know, else one JSON line for each version.

Run: `python -m pytest scripts/test_runtime_crate_gate.py -q`
"""

from __future__ import annotations

import http.server
import json
import subprocess
import sys
import threading
from pathlib import Path

import pytest

SCRIPT = Path(__file__).with_name("check_runtime_crate.py")
KEY = "key-of-the-index"
CUT = '{"name": "sea'


def _rows(**versions: bool) -> str:
    rows = [{"name": "seamd", "vers": v.strip("v").replace("_", "."), "yanked": y} for v, y in versions.items()]
    return "\n".join(map(json.dumps, rows)) + "\n"


@pytest.fixture
def ask():
    """ask(answers, key) runs the script; the n-th request gets the n-th answer, the last one repeats."""
    seen: list[tuple[str, str | None]] = []

    class Index(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            key = self.headers.get("X-Api-Key")
            seen.append((self.path, key))
            code, body = self.server.answers[min(len(seen), len(self.server.answers)) - 1]
            if key != KEY:
                code, body = 401, ""
            self.send_response(code)
            if code == 302:
                self.send_header("Location", "/elsewhere")
            cut = 9 if body == CUT else 0  # the connection ends before the answer does
            self.send_header("Content-Length", str(len(body) + cut))
            self.end_headers()
            self.wfile.write(body.encode())

        def log_message(self, *args: object) -> None: ...

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Index)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def run(*answers: tuple[int, str], key: str = KEY, version: str = "1.2.3"):
        server.answers = answers
        env = {
            "CRATE_INDEX": f"http://127.0.0.1:{server.server_port}",
            "CLOUDSMITH_API_KEY": key,
            "ATTEMPTS": "3",
            "INTERVAL": "0",
        }
        r = subprocess.run([sys.executable, SCRIPT, version], env=env, capture_output=True, text=True)
        assert r.stderr == "" and KEY not in r.stdout
        return r.returncode, r.stdout, seen

    yield run
    server.shutdown()


def test_a_version_in_the_index_passes_at_once(ask) -> None:
    code, _, seen = ask((200, _rows(v1_2_2=False, v1_2_3=False)))
    assert code == 0 and seen == [("/se/am/seamd", KEY)]


def test_a_version_that_arrives_late_is_waited_for(ask) -> None:
    code, _, seen = ask((200, _rows(v1_2_2=False)), (503, ""), (200, _rows(v1_2_3=False)))
    assert code == 0 and len(seen) == 3


@pytest.mark.parametrize(
    ("answer", "says", "asked"),
    [
        ((200, _rows(v1_2_30=False, v11_2_3=False)), "has no seamd 1.2.3", 3),
        ((200, ""), "has no seamd 1.2.3", 3),
        ((404, ""), "has no seamd 1.2.3", 3),
        ((200, _rows(v1_2_3=True)), "withdrawn", 1),
        ((503, ""), "HTTP 503", 3),
        ((302, ""), "HTTP 302", 3),
        ((200, CUT), "IncompleteRead", 3),
        ((200, "<html>1.2.3</html>"), "JSONDecodeError", 3),
        ((200, '{"name": "seamd", "vers": "1.2.3"}'), "KeyError", 3),
    ],
)
def test_anything_else_is_a_refusal(ask, answer: tuple[int, str], says: str, asked: int) -> None:
    code, out, seen = ask(answer)
    assert code == 1 and "::error::" in out and says in out, out
    assert len(seen) == asked and {path for path, _ in seen} == {"/se/am/seamd"}


@pytest.mark.parametrize(("key", "says", "asked"), [("", "no key", 0), ("wrong", "did not accept the key", 1)])
def test_without_a_good_key_there_is_no_release(ask, key: str, says: str, asked: int) -> None:
    code, out, seen = ask((200, _rows(v1_2_3=False)), key=key)
    assert code == 1 and says in out and len(seen) == asked
