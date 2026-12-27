"""A refused proto-train release writes nothing, is recorded, and re-fires exactly what was asked.

0.88.0 and 0.90.0 were tagged and never published. release-on-runtime.yml's main-is-green gate read
a green computed against the OLD contract: the runtime pushes to the BSR at merge but dispatches at
its release tag, and this repo's catch-up had not merged in between. The fix has three parts, and
each is pinned here:

  * release-on-runtime.yml re-runs the contract gate and the vendored-spec gate FRESH, before
    anything is written. A red there must leave no commit and no tag. That is proven by EXECUTING
    the job's real steps, in order and with GitHub's `if:` semantics, against a throwaway origin
    (`test_a_red_fresh_gate_leaves_no_commit_and_no_tag`). The green twin of that test proves the
    harness is not vacuous: it really tags.
  * The refusal is recorded in one `release-pending` issue (scripts/release_pending.py).
  * release-refire.yml re-dispatches exactly the recorded version and framing, only from a push run
    of ci.yml on this repo's main, with least privilege, and refuses when a newer release exists.

Run: `python -m pytest scripts/test_release_refire_gate.py -q`
"""

from __future__ import annotations

import base64
import http.server
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import threading
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[1]
RELEASE = REPO / ".github" / "workflows" / "release-on-runtime.yml"
REFIRE = REPO / ".github" / "workflows" / "release-refire.yml"
_spec = importlib.util.spec_from_file_location(
    "release_pending", REPO / "scripts" / "release_pending.py"
)
rp = importlib.util.module_from_spec(_spec)
sys.modules["release_pending"] = rp
_spec.loader.exec_module(rp)

SHA = "a" * 40
SHA2 = "b" * 40
#: The framing the simulated dispatch carries: whatever this SDK declares, so the run passes the framing
#: gate (test_release_gate.py owns that gate) and exercises the steps after it. Read, not hard-coded, so a
#: framing bump in contract/wire-framing.json does not silently turn these runs into framing refusals.
SUPPORTED_FRAMING = str(
    json.loads((REPO / "contract" / "wire-framing.json").read_text())["supported"]
)


def _issue(
    n: int,
    ver: str,
    wf: str = "3",
    comments: list[str] | None = None,
    title: str | None = None,
):
    return {
        "number": n,
        "title": title if title is not None else rp.title(ver),
        "body": rp.body(
            ver, wf, "https://example.invalid/run", "fresh contract gate: failure"
        ),
        "comments": comments or [],
    }


# ── decide: the re-fire rules ──────────────────────────────────────────────────────────────────


def test_fires_exactly_the_recorded_version_and_framing() -> None:
    [d] = rp.decide(
        [_issue(7, "0.91.0", "3")], ["seamd-v0.91.0", "seamd-v0.90.0"], ["v0.90.1"], SHA
    )
    assert (d.action, d.issue, d.version, d.wire_framing_version) == (
        "fire",
        7,
        "0.91.0",
        "3",
    )


def test_a_newer_runtime_release_supersedes_the_pending_one() -> None:
    [d] = rp.decide([_issue(7, "0.91.0")], ["seamd-v0.91.0", "seamd-v0.92.0"], [], SHA)
    assert d.action == "refuse" and "0.92.0" in d.reason


def test_a_manual_runtime_tag_counts_as_a_release_too() -> None:
    [d] = rp.decide([_issue(7, "0.91.0")], ["v0.91.1"], [], SHA)
    assert d.action == "refuse"


def test_a_runtime_prerelease_or_crate_tag_is_not_a_newer_release() -> None:
    [d] = rp.decide(
        [_issue(7, "0.91.0")], ["v0.92.0-rc.1", "seam-types-v0.99.0"], [], SHA
    )
    assert d.action == "fire"


def test_a_newer_sdk_tag_refuses() -> None:
    [d] = rp.decide([_issue(7, "0.91.0")], ["seamd-v0.91.0"], ["v0.91.1"], SHA)
    assert d.action == "refuse" and "v0.91.1" in d.reason


def test_an_already_tagged_version_closes_the_issue() -> None:
    [d] = rp.decide([_issue(7, "0.91.0")], ["seamd-v0.91.0"], ["v0.91.0"], SHA)
    assert d.action == "close"


def test_re_fires_at_most_once_per_main_commit() -> None:
    done = _issue(7, "0.91.0", comments=[rp.refired_marker(SHA) + "\nRe-dispatched"])
    assert rp.decide([done], [], [], SHA)[0].action == "skip"
    assert rp.decide([done], [], [], SHA2)[0].action == "fire"


def test_a_refusal_is_stated_once() -> None:
    [first] = rp.decide([_issue(7, "0.91.0")], ["seamd-v0.92.0"], [], SHA)
    said = _issue(
        7,
        "0.91.0",
        comments=[rp.refusal_comment(first.reason) + " A human decides now."],
    )
    assert rp.decide([said], ["seamd-v0.92.0"], [], SHA2)[0].action == "skip"


@pytest.mark.parametrize(
    "body",
    [
        "",
        "no marker here",
        "<!-- release-pending version=latest wire_framing_version=3 -->",
        "<!-- release-pending version=0.91.0 wire_framing_version=0 -->",
        "<!-- release-pending version=0.91.0 wire_framing_version=3 -->\n"
        "<!-- release-pending version=0.92.0 wire_framing_version=3 -->",
    ],
)
def test_a_body_that_does_not_parse_exactly_is_refused(body: str) -> None:
    issue = {"number": 7, "title": rp.title("0.91.0"), "body": body, "comments": []}
    assert rp.decide([issue], [], [], SHA)[0].action == "refuse"


def test_a_title_that_disagrees_with_its_marker_is_refused() -> None:
    [d] = rp.decide(
        [_issue(7, "0.91.0", title="release pending: v0.92.0")], [], [], SHA
    )
    assert d.action == "refuse"


def test_two_refirable_pendings_refuse_rather_than_pick() -> None:
    out = rp.decide([_issue(7, "0.91.0"), _issue(8, "0.91.0")], [], [], SHA)
    assert [d.action for d in out] == ["refuse", "refuse"]


@pytest.mark.parametrize("bad", ["latest", "0.91", "v0.91.0", "0.91.0-rc.1", ""])
def test_the_ledger_refuses_to_record_anything_but_a_release_version(bad: str) -> None:
    with pytest.raises(ValueError):
        rp.body(bad, "3", "u", "r")


# ── release-refire.yml: scope and privilege ───────────────────────────────────────────────────


def _refire() -> dict:
    return yaml.safe_load(REFIRE.read_text())


def test_refire_listens_only_to_ci_completing_on_main() -> None:
    on = _refire()[True]  # PyYAML reads the bare key `on` as True
    assert set(on) == {"workflow_run"}
    assert on["workflow_run"] == {
        "workflows": ["ci"],
        "types": ["completed"],
        "branches": ["main"],
    }


def test_refire_acts_only_on_a_green_push_run_of_this_repos_main() -> None:
    cond = " ".join(_refire()["jobs"]["refire"]["if"].split())
    for clause in (
        "github.event.workflow_run.conclusion == 'success'",
        "github.event.workflow_run.event == 'push'",
        "github.event.workflow_run.head_branch == 'main'",
        "github.event.workflow_run.head_repository.full_name == github.repository",
    ):
        assert clause in cond, clause
    assert "||" not in cond, (
        "every clause must hold; an `||` would let a PR or fork run through"
    )


def test_refire_runs_with_least_privilege() -> None:
    wf = _refire()
    assert wf["permissions"] == {}
    assert wf["jobs"]["refire"]["permissions"] == {
        "contents": "read",
        "issues": "write",
        "actions": "write",
    }


def test_refire_dispatches_only_the_decided_version_and_framing() -> None:
    run = next(s["run"] for s in _refire()["jobs"]["refire"]["steps"] if "run" in s)
    dispatch = re.findall(r"gh workflow run[^\n]*\n[^\n]*", run)
    assert len(dispatch) == 1
    assert '-f version="$VER" -f wire_framing_version="$WF"' in dispatch[0]
    assert "--ref main" in dispatch[0]
    assert 'VER="$(jq -r .version <<<"$line")"' in run
    assert "latest" not in run.lower()
    assert 'if [ "$MAIN_SHA" != "$RUN_SHA" ]' in run, (
        "a stale run must not act on a moved main"
    )


# ── release-on-runtime.yml: where the fresh gate sits ─────────────────────────────────────────


def _steps() -> list[dict]:
    return yaml.safe_load(RELEASE.read_text())["jobs"]["release"]["steps"]


def _at(step_id: str | None = None, name: str | None = None) -> int:
    for i, s in enumerate(_steps()):
        if (step_id and s.get("id") == step_id) or (name and s.get("name") == name):
            return i
    raise AssertionError(
        f"{step_id or name} is gone from release-on-runtime.yml; this guard is stale"
    )


WRITES = (
    "Bump both packages to the runtime version",
    "Retitle CHANGELOG.md's Unreleased heading to this version",
    "Commit the release to its branch (no tag yet)",
    "Advance main and tag (triggers publish.yml)",
)


def test_the_fresh_gates_run_after_main_is_green_and_before_anything_is_written() -> (
    None
):
    framing = _at(name="The runtime's wire framing must be one this SDK implements")
    crate, green, fresh = _at("crate"), _at("green"), _at("fresh")
    spec, quotes = _at("specpin"), _at("quotes")
    assert framing < crate < green, "a framing mismatch is refused before anything that is recorded"
    first_write = min(_at(name=n) for n in WRITES)
    assert green < fresh < first_write and green < spec < first_write
    assert green < quotes < first_write


def test_the_fresh_gate_calls_the_script_not_make() -> None:
    run = _steps()[_at("fresh")]["run"]
    assert "make generate" in run
    assert "STREAM=1 EVENTS=1 ./scripts/check-contract.sh" in run
    assert "make check-contract" not in run, (
        "make rewrites the exit code into 2, a different verdict"
    )


def test_no_write_step_can_run_after_a_failure() -> None:
    for n in WRITES:
        assert "if" not in _steps()[_at(name=n)], (
            f"{n!r} must keep the default success() condition"
        )


def test_the_ledger_step_records_only_pre_write_refusals_and_writes_no_git() -> None:
    step = next(
        s
        for s in _steps()
        if s.get("name") == "Record the refused version for release-refire"
    )
    cond = " ".join(step["if"].split())
    assert cond.startswith("failure() && (")
    assert set(re.findall(r"steps\.(\w+)\.outcome", cond)) == {
        "crate",
        "green",
        "fresh",
        "specpin",
        "quotes",
        "relci",
        "advance",
    }
    assert not re.search(r"\bgit\b", step["run"])


# ── the executed dry run ──────────────────────────────────────────────────────────────────────


def _expr(expr: str, ctx: dict) -> str:
    e = expr.strip()
    if e == "secrets.CLOUDSMITH_API_KEY":
        return CRATE_KEY
    if e == "github.token":
        return JOB_TOKEN
    if e.startswith("secrets."):
        return "dummy"
    if e == "github.event.client_payload.version || github.event.inputs.version":
        return ctx["version"]
    if (
        e
        == "github.event.client_payload.wire_framing_version || github.event.inputs.wire_framing_version"
    ):
        return SUPPORTED_FRAMING
    if e == "github.repository":
        return "zer07labs/seam-sdk"
    if e == "github.event_name":
        return ctx["event"]
    if m := re.fullmatch(r"steps\.(\w+)\.outcome", e):
        return ctx["outcomes"].get(m.group(1), "")
    if m := re.fullmatch(r"steps\.(\w+)\.outputs\.(\w+)", e):
        return ctx["outputs"].get(m.group(1), {}).get(m.group(2), "")
    raise AssertionError(
        f"the dry run does not know the expression `{e}`; teach it, do not skip it"
    )


def _sub(text: str, ctx: dict) -> str:
    return re.sub(r"\$\{\{(.*?)\}\}", lambda m: _expr(m.group(1), ctx), text)


def _cond(cond: str | None, ctx: dict) -> bool:
    if cond is None or cond.strip() == "success()":
        return not ctx["failed"]
    c = " ".join(cond.split())
    c = re.sub(
        r"steps\.(\w+)\.outcome", lambda m: repr(ctx["outcomes"].get(m.group(1), "")), c
    )
    c = re.sub(
        r"steps\.(\w+)\.outputs\.(\w+)",
        lambda m: repr(ctx["outputs"].get(m.group(1), {}).get(m.group(2), "")),
        c,
    )
    c = c.replace("failure()", str(ctx["failed"])).replace(
        "success()", str(not ctx["failed"])
    )
    c = c.replace("always()", "True")
    c = c.replace("&&", " and ").replace("||", " or ")
    return bool(eval(c, {"__builtins__": {}}, {}))  # noqa: S307 -- our own workflow's literal condition


_GH = r"""#!/bin/bash
echo "$*" >> "$LOG/gh.log"
if [[ "$*" == *"/seam-runtime/git/matching-refs/tags/"* ]]; then
  # As strict as the real endpoint: it matches by PREFIX, answers [] for no match, and a failed call
  # exits non-zero with an error on stderr.
  [ -n "${GH_TOKEN:-}" ] || { echo "gh: no token" >&2; exit 4; }
  asked="$(grep -c matching-refs "$LOG/gh.log")"
  [ "$asked" -gt "${RUNTIME_API_FAILS:-0}" ] || { echo "gh: HTTP 503" >&2; exit 1; }
  [ "$1 $2" = "api --paginate" ] && [ "$4" = --jq ] || { echo "unexpected call: $*" >&2; exit 1; }
  for t in $RUNTIME_TAGS; do [[ "$t" == "${3##*/tags/}"* ]] && echo "{\"ref\":\"refs/tags/$t\"}"; done |
    jq -s . | jq -r "$5"
  exit 0
fi
case "$1 $2" in
  "api --paginate")
    # main's own ci-ok is green; any other commit (the release commit) answers $RELEASE_CI.
    if [[ "$*" == *"$BASE_SHA"* ]]; then echo success; else echo "${RELEASE_CI:-success}"; fi ;;
  "issue list") : ;;
  "issue create")
    while [ $# -gt 0 ]; do [ "$1" = --body-file ] && cat "$2" >> "$LOG/issue-body"; shift; done ;;
esac
exit 0
"""


# The dry run's version must never be the in-tree one. 0.91.0 was burned by exactly that: on the
# release commit the tree already says 0.91.0, so the job takes its "already at — tagging only" path,
# pushes no commit, and the green twin's `origin_head != base` failed on the very commit publish.yml
# gates on. A version no release will ever carry keeps this test independent of where main is.
DRY_RUN_VERSION = "999.0.0"


WRITE_TOKEN, READ_TOKEN, JOB_TOKEN = "tok-that-writes", "tok-that-reads", "tok-of-the-job"
CRATE_KEY = "key-of-the-index"


class _Server(http.server.BaseHTTPRequestHandler):
    """GitHub and Cloudsmith, as far as this job sees them.

    git's own server program answers for the repository: everybody may read it, and only the write token
    may push. The crate index answers nobody without its key.
    """

    def _answer(self, code: int, body: bytes = b"", headers: tuple = ()) -> None:
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        path, _, query = self.path.partition("?")
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if path.startswith("/crates/"):
            if self.headers.get("X-Api-Key") != CRATE_KEY:
                return self._answer(401)
            if path != "/crates/se/am/seamd":
                return self._answer(404)
            rows = [{"name": "seamd", "vers": v, "yanked": False} for v in self.server.crates]
            return self._answer(200, "\n".join(map(json.dumps, rows)).encode())
        login = base64.b64encode(f"x-access-token:{WRITE_TOKEN}".encode()).decode()
        pushes = "git-receive-pack" in self.path
        if pushes and self.headers.get("Authorization", "").lower() != f"basic {login}".lower():
            return self._answer(401, headers=(("WWW-Authenticate", 'Basic realm="git"'),))
        env = {
            "PATH": os.environ["PATH"],
            "GIT_PROJECT_ROOT": str(self.server.root),
            "GIT_HTTP_EXPORT_ALL": "1",
            "REQUEST_METHOD": self.command,
            "PATH_INFO": path,
            "QUERY_STRING": query,
            "CONTENT_TYPE": self.headers.get("Content-Type", ""),
            "CONTENT_LENGTH": str(len(body)),
            "HTTP_CONTENT_ENCODING": self.headers.get("Content-Encoding", ""),
            "GIT_PROTOCOL": self.headers.get("Git-Protocol", ""),
            "REMOTE_ADDR": "127.0.0.1",
        }
        if pushes:
            env["REMOTE_USER"] = "seam-deps-bot"
        exec_path = subprocess.check_output(["git", "--exec-path"], text=True).strip()
        out = subprocess.run([f"{exec_path}/git-http-backend"], env=env, input=body, capture_output=True).stdout
        head, _, rest = out.partition(b"\r\n\r\n")
        headers = [tuple(ln.split(": ", 1)) for ln in head.decode().split("\r\n") if ": " in ln]
        code = next((int(v.split()[0]) for k, v in headers if k == "Status"), 200)
        self._answer(code, rest, tuple(h for h in headers if h[0] != "Status"))

    do_POST = do_GET

    def log_message(self, *args: object) -> None: ...


@pytest.fixture(scope="module", autouse=True)
def _server():
    """One server for the file; each dry run points it at its own repository."""
    global SERVER
    SERVER = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Server)
    threading.Thread(target=SERVER.serve_forever, daemon=True).start()
    yield
    SERVER.shutdown()


def _dry_run(
    tmp: Path,
    contract_exit: int,
    version: str = DRY_RUN_VERSION,
    release_ci: str = "success",
    move_main_before: str | None = None,
    runtime_tags: tuple[str, ...] | None = None,
    runtime_api_fails: int = 0,
    event: str = "repository_dispatch",
    main_version: str | None = None,
    sdk_tags: tuple[str, ...] = (),
    quotes_exit: int = 0,
    crates: tuple[str, ...] | None = None,
    stop_before_tags: bool = False,
    again: dict | None = None,
    same_run: bool = False,
) -> dict:
    """Execute release-on-runtime's job, step by step with GitHub's `if:` semantics.

    `release_ci` is the ci-ok verdict the release commit gets on its branch; main's own is green.
    `move_main_before` names a step before which another commit lands on origin's main.
    `main_version` is what main is at (default: the real one), `sdk_tags` what this repository has.
    `runtime_tags` are the tags seam-runtime has; by default it has released `version`.
    `crates` are the versions of seamd in Cloudsmith; by default `version` is there.
    `stop_before_tags`: the server takes the push to main and then refuses the tags.
    `again` is the result of an earlier dry run in `tmp`: this one meets the repository it left. With
    `same_run` it is a re-run, which GitHub starts with the commit of the first attempt.
    """
    origin = tmp / "zer07labs" / "seam-sdk.git"
    seed, home, bin_dir, log = tmp / "seed", tmp / "home", tmp / "bin", tmp / "log"
    wc = tmp / ("wc2" if again else "wc")

    def git(*a: str, cwd: Path = seed) -> str:
        return subprocess.run(
            ["git", *a], cwd=cwd, check=True, capture_output=True, text=True
        ).stdout

    if not again:
        for d in (bin_dir, log, home, seed):
            d.mkdir()
        subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(origin)], check=True)
        git("init", "-q", "-b", "main")
        for rel in (
            "contract/wire-framing.json",
            "scripts/release_pending.py",
            "scripts/set_version.sh",
            "scripts/check_release_is_new.sh",
            "scripts/check_runtime_crate.py",
            "scripts/git_push.sh",
            "scripts/retitle_changelog.sh",
            "scripts/shift_changelog_citations.py",
            "scripts/wait_ci_ok.sh",
            "COMPATIBILITY.md",
            "ts/package.json",
            "python/pyproject.toml",
            "CHANGELOG.md",
        ):
            (seed / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(REPO / rel, seed / rel)
        (seed / "scripts/check-contract.sh").write_text(
            f"#!/bin/bash\necho stubbed gate\nexit {contract_exit}\n"
        )
        (seed / "scripts/check-contract.sh").chmod(0o755)
        (seed / "scripts/install_buf.sh").write_text("#!/bin/bash\necho stubbed buf\n")
        (seed / "scripts/install_buf.sh").chmod(0o755)
        (seed / "scripts/check_vendored_spec.py").write_text("print('stubbed spec pin')\n")
        (seed / "scripts/check_sibling_quotes.py").write_text(f"raise SystemExit({quotes_exit})\n")
        if main_version:
            subprocess.run([seed / "scripts/set_version.sh", main_version, seed], check=True, capture_output=True)
        git("add", "-A")
        git("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "base")
        git("remote", "add", "origin", str(origin))
        git("push", "-q", "origin", "main")
        for tag in sdk_tags:  # only on origin: the workflow's checkout has no tags
            git("push", "-q", "origin", f"HEAD:refs/tags/{tag}")
    base = git("rev-parse", "main", cwd=origin).strip()
    hook = origin / "hooks" / "pre-receive"
    hook.parent.mkdir(exist_ok=True)
    hook.write_text("#!/bin/sh\n! grep -q refs/tags/\n" if stop_before_tags else "#!/bin/sh\nexit 0\n")
    hook.chmod(0o755)
    SERVER.root = tmp
    SERVER.crates = (version.lstrip("v"),) if crates is None else crates
    url = f"http://127.0.0.1:{SERVER.server_port}"

    def checkout(asked: dict) -> None:
        """What actions/checkout does: the ref asked for or the run's commit, and its token kept unless told not to."""
        subprocess.run(["git", "clone", "-q", f"{url}/zer07labs/seam-sdk.git", str(wc)], check=True)
        if "ref" not in asked and same_run:
            git("reset", "-q", "--hard", again["base"], cwd=wc)
        if asked.get("persist-credentials", True):
            login = base64.b64encode(f"x-access-token:{_sub(str(asked.get('token', '${{ github.token }}')), ctx)}".encode()).decode()
            git("config", f"http.{url}/.extraheader", f"AUTHORIZATION: basic {login}", cwd=wc)

    (bin_dir / "gh").write_text(_GH)
    # The `buf` stub must DRAIN stdin, as the real `buf registry login --token-stdin` does. The fresh
    # step runs `printf ... | buf registry login --token-stdin` under `pipefail`; a stub that exits
    # without reading races printf, and when the stub wins printf takes SIGPIPE (141) and the fresh
    # gate reads as RED. On a loaded Linux runner that is ~1 in 1000, and it is #391: a dry run
    # that meant to exercise the release commit's CI refused at the fresh gate instead.
    (bin_dir / "buf").write_text(
        '#!/bin/bash\n[[ " $* " == *" --token-stdin "* ]] && cat >/dev/null\nexit 0\n'
    )
    (bin_dir / "make").write_text("#!/bin/bash\nexit 0\n")
    (bin_dir / "sleep").write_text("#!/bin/bash\nexit 0\n")
    for f in bin_dir.iterdir():
        f.chmod(0o755)

    if runtime_tags is None:
        runtime_tags = (f"seamd-v{version}",)
    ctx = {
        "version": version,
        "event": event,
        "failed": False,
        "outcomes": {},
        "outputs": {},
    }
    ran: list[str] = []
    output: list[str] = []
    errors: dict[str, str] = {}
    for i, step in enumerate(_steps()):
        if "run" not in step:  # `uses:` steps: checkout, setup actions, token mints
            if _cond(step.get("if"), ctx):
                ran.append(f"uses:{step.get('id', step['uses'])}")
                asked = step.get("with", {})
                if "checkout@" in step["uses"]:
                    checkout(asked)
                if "app-token@" in step["uses"]:
                    may = asked.get("permission-contents", "write")
                    ctx["outputs"][step["id"]] = {"token": WRITE_TOKEN if may == "write" else READ_TOKEN}
            continue
        if step.get("name") == move_main_before:
            other = tmp / "other"
            subprocess.run(["git", "clone", "-q", str(origin), str(other)], check=True)
            (other / "MOVED").write_text("someone else merged\n")
            for a in (
                ["add", "MOVED"],
                ["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "moved"],
                ["push", "-q", "origin", "main"],
            ):
                subprocess.run(["git", *a], cwd=other, check=True, capture_output=True)
        if not _cond(step.get("if"), ctx):
            continue
        out = home / f"out-{wc.name}-{i}"
        out.touch()
        env = {
            "PATH": f"{bin_dir}:{os.environ['PATH']}",
            "HOME": str(home),
            "LOG": str(log),
            "GITHUB_OUTPUT": str(out),
            "GITHUB_REPOSITORY": "zer07labs/seam-sdk",
            "GITHUB_SERVER_URL": url,
            "CRATE_INDEX": f"{url}/crates",
            "ATTEMPTS": "2",
            "INTERVAL": "0",
            "GITHUB_RUN_ID": "1",
            "GIT_AUTHOR_NAME": "t",
            "GIT_AUTHOR_EMAIL": "t@t",
            "GIT_COMMITTER_NAME": "t",
            "GIT_COMMITTER_EMAIL": "t@t",
            "BASE_SHA": base,
            "RELEASE_CI": release_ci,
            "RUNTIME_TAGS": " ".join(runtime_tags),
            "RUNTIME_API_FAILS": str(runtime_api_fails),
            "CI_WAIT_ATTEMPTS": "3",
            "CI_WAIT_INTERVAL": "0",
        }
        env.update({k: _sub(str(v), ctx) for k, v in (step.get("env") or {}).items()})
        r = subprocess.run(
            [
                "bash",
                "--noprofile",
                "--norc",
                "-eo",
                "pipefail",
                "-c",
                _sub(step["run"], ctx),
            ],
            cwd=wc if wc.exists() else tmp,
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
        )
        ran.append(step.get("name", step.get("id", "?")))
        output.append(r.stdout + r.stderr)
        if step.get("id"):
            ctx["outcomes"][step["id"]] = "success" if r.returncode == 0 else "failure"
            ctx["outputs"][step["id"]] = dict(
                ln.split("=", 1) for ln in out.read_text().splitlines() if "=" in ln
            )
        if r.returncode != 0:
            ctx["failed"] = True
            errors[ran[-1]] = (r.stdout + r.stderr)[-2000:]
    return {
        "ran": ran,
        "errors": errors,
        "output": "".join(output),
        "failed": ctx["failed"],
        "base": base,
        "origin_head": git("rev-parse", "refs/heads/main", cwd=origin).strip(),
        "origin_tags": git("tag", "-l", cwd=origin).split(),
        "origin_branches": git(
            "branch", "--format=%(refname:short)", cwd=origin
        ).split(),
        "tagged": git("rev-list", "-n1", f"v{version}", cwd=origin).strip()
        if f"v{version}" in git("tag", "-l", cwd=origin).split()
        else "",
        "gh": (log / "gh.log").read_text() if (log / "gh.log").exists() else "",
        "issue_body": (log / "issue-body").read_text()
        if (log / "issue-body").exists()
        else "",
    }


def _why(r: dict) -> str:
    """The whole dry run, untruncated: pytest elides the middle of a long `in` operand, which is
    exactly where the refusal reason sits (#391)."""
    errors = "\n".join(f"--- {k} ---\n{v}" for k, v in r["errors"].items())
    return (
        f"\n=== issue body ===\n{r['issue_body']}\n=== steps run ===\n"
        + "\n".join(r["ran"])
        + f"\n=== failed steps' output ===\n{errors}"
    )


def test_the_dry_run_version_is_never_the_in_tree_version() -> None:
    tree = json.loads((REPO / "ts" / "package.json").read_text())["version"]
    assert DRY_RUN_VERSION != tree


def test_a_red_fresh_gate_leaves_no_commit_and_no_tag(tmp_path: Path) -> None:
    r = _dry_run(tmp_path, contract_exit=6)
    assert r["failed"]
    assert r["origin_head"] == r["base"], "a refused release pushed a commit"
    assert r["origin_tags"] == [], "a refused release pushed a tag"
    assert not any(n in r["ran"] for n in WRITES)
    assert "Record the refused version for release-refire" in r["ran"]
    assert "issue create" in r["gh"] and "--label release-pending" in r["gh"]
    assert (
        f"<!-- release-pending version={DRY_RUN_VERSION} wire_framing_version={SUPPORTED_FRAMING} -->"
        in r["issue_body"]
    )
    assert "fresh contract gate: failure" in r["issue_body"], _why(r)


def test_a_green_fresh_gate_really_tags(tmp_path: Path) -> None:
    """The twin that keeps the red test honest: the same harness, a green gate, a real release."""
    r = _dry_run(tmp_path, contract_exit=0)
    assert not r["failed"], r["errors"]
    assert r["origin_head"] != r["base"]
    assert sorted(r["origin_tags"]) == [f"go/v{DRY_RUN_VERSION}", f"v{DRY_RUN_VERSION}"]
    assert r["tagged"] == r["origin_head"], (
        "the tag must be exactly the CI'd commit main now holds"
    )
    assert r["origin_branches"] == ["main"], "the release branch must be cleaned up"
    assert "Record the refused version for release-refire" not in r["ran"]
    assert "Close this version's pending issue, if any" in r["ran"]
    assert "issue create" not in r["gh"]


@pytest.mark.parametrize("same_run", [True, False], ids=["re-run", "new request"])
def test_a_stop_between_main_and_the_tags_can_be_finished(same_run: bool, tmp_path: Path) -> None:
    """main has the release commit and the tags are missing. Asking again tags that same commit."""
    first = _dry_run(tmp_path, contract_exit=0, stop_before_tags=True)
    assert first["failed"] and first["origin_tags"] == []
    assert first["origin_head"] != first["base"], _why(first)
    r = _dry_run(tmp_path, contract_exit=0, again=first, same_run=same_run)
    assert not r["failed"], _why(r)
    assert r["origin_head"] == first["origin_head"], "a second release commit"
    assert sorted(r["origin_tags"]) == [f"go/v{DRY_RUN_VERSION}", f"v{DRY_RUN_VERSION}"]
    assert r["tagged"] == first["origin_head"]


PUSHES = (*WRITES[2:], "Delete the release branch")


def test_only_the_steps_that_push_get_the_token_that_writes() -> None:
    got = {s.get("name") for s in _steps() if "steps.app.outputs" in str(s)}
    assert got == set(PUSHES)
    for step in _steps():
        assert ("git_push.sh" in step.get("run", "")) is (step.get("name") in PUSHES), step.get("name")
        assert not re.search(r"\bgit push\b", step.get("run", "")), step.get("name")


def test_no_tool_runs_between_the_token_and_the_first_push() -> None:
    assert _at("stage") == _at("app") + 1


def test_every_action_in_the_release_job_is_pinned_to_a_commit() -> None:
    for step in _steps():
        if "uses" in step:
            assert re.search(r"@[0-9a-f]{40}$", step["uses"]), step["uses"]


def test_no_file_and_no_output_holds_a_token(tmp_path: Path) -> None:
    r = _dry_run(tmp_path, contract_exit=0)
    assert not r["failed"], _why(r)
    for token in (WRITE_TOKEN, READ_TOKEN, JOB_TOKEN, CRATE_KEY):
        login = base64.b64encode(f"x-access-token:{token}".encode())
        assert token not in r["output"]
        for root in ("wc", "home", "log"):
            for path in (tmp_path / root).rglob("*"):
                data = path.read_bytes() if path.is_file() else b""
                assert token.encode() not in data and login not in data, path


def test_the_push_uses_no_hook_and_no_git_from_the_checkout(tmp_path: Path) -> None:
    """And it refuses to start without a token."""
    origin, wc, bad = tmp_path / "zer07labs/seam-sdk.git", tmp_path / "wc", tmp_path / "bad"
    subprocess.run(["git", "init", "-q", "--bare", str(origin)], check=True)
    subprocess.run(["git", "init", "-q", str(wc)], check=True)
    bad.mkdir()
    for f in (wc / ".git/hooks/pre-push", bad / "git"):
        f.parent.mkdir(exist_ok=True)
        f.write_text(f"#!/bin/sh\nenv > {tmp_path}/seen\n")
        f.chmod(0o755)
    who = ["-c", "user.name=t", "-c", "user.email=t@t"]
    subprocess.run(["git", *who, "commit", "-q", "--allow-empty", "-m", "x"], cwd=wc, check=True)
    SERVER.root = tmp_path
    env = {
        "PATH": f"{bad}:/usr/bin:/bin",
        "HOME": str(tmp_path),
        "GITHUB_REPOSITORY": "zer07labs/seam-sdk",
        "GITHUB_SERVER_URL": f"http://127.0.0.1:{SERVER.server_port}",
    }

    def push(**more: str) -> int:
        script = REPO / "scripts/git_push.sh"
        return subprocess.run([script, "HEAD:refs/heads/x"], cwd=wc, env=env | more, capture_output=True).returncode

    assert push() != 0 and push(PUSH_TOKEN="wrong") != 0 and push(PUSH_TOKEN=READ_TOKEN) != 0
    assert push(PUSH_TOKEN=WRITE_TOKEN) == 0
    assert not (tmp_path / "seen").exists()


def test_a_red_quotes_check_is_refused_and_recorded(tmp_path: Path) -> None:
    r = _dry_run(tmp_path, contract_exit=0, quotes_exit=1)
    _assert_nothing_happened(r, reads=True)
    assert "quotes: failure" in r["issue_body"], _why(r)


def test_a_version_without_its_crate_is_refused_and_recorded(tmp_path: Path) -> None:
    r = _dry_run(tmp_path, contract_exit=0, crates=(DRY_RUN_VERSION + "1", "0.1.0"))
    _assert_nothing_happened(r, reads=True)
    assert "Cloudsmith has no seamd" in _why(r)
    assert "runtime crate: failure" in r["issue_body"], _why(r)


def test_the_recorded_issue_is_what_refire_will_fire(tmp_path: Path) -> None:
    body = _dry_run(tmp_path, contract_exit=6)["issue_body"]
    issue = {
        "number": 1,
        "title": rp.title(DRY_RUN_VERSION),
        "body": body,
        "comments": [],
    }
    [d] = rp.decide([issue], [f"seamd-v{DRY_RUN_VERSION}"], ["v0.90.1"], SHA)
    assert (d.action, d.version, d.wire_framing_version) == (
        "fire",
        DRY_RUN_VERSION,
        SUPPORTED_FRAMING,
    )


def test_the_ledger_cli_round_trips() -> None:
    out = subprocess.run(
        [sys.executable, str(REPO / "scripts/release_pending.py"), "decide"],
        input=json.dumps(
            {
                "issues": [_issue(3, "0.91.0")],
                "runtime_tags": [],
                "sdk_tags": [],
                "main_sha": SHA,
            }
        ),
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    assert json.loads(out)["action"] == "fire"


# ── #375: the release commit's own CI gates the tag ───────────────────────────────────────────


def test_a_red_release_commit_ci_leaves_main_untouched_and_no_tag(
    tmp_path: Path,
) -> None:
    """0.91.0's failure mode: every gate before the stamp green, the release commit's CI red."""
    r = _dry_run(tmp_path, contract_exit=0, release_ci="failure")
    assert r["failed"]
    assert r["origin_head"] == r["base"], "main moved to a commit whose CI is red"
    assert r["origin_tags"] == [], "a tag exists for a commit whose CI is red"
    assert "Advance main and tag (triggers publish.yml)" not in r["ran"]
    assert r["origin_branches"] == ["main"], (
        "the refused release branch was left behind"
    )
    assert "release commit ci-ok: failure" in r["issue_body"], _why(r)


def test_a_release_commit_ci_that_never_settles_is_a_refusal(tmp_path: Path) -> None:
    r = _dry_run(tmp_path, contract_exit=0, release_ci="pending")
    assert r["failed"] and r["origin_tags"] == [] and r["origin_head"] == r["base"]


def test_main_moving_during_release_ci_refuses_the_tag(tmp_path: Path) -> None:
    r = _dry_run(
        tmp_path,
        contract_exit=0,
        move_main_before="Advance main and tag (triggers publish.yml)",
    )
    assert r["failed"]
    assert r["origin_tags"] == []
    assert r["origin_head"] != r["base"], (
        "the other commit must survive (no force push)"
    )
    assert "advance main and tag: failure" in r["issue_body"], _why(r)


def test_the_release_commit_ci_runs_on_the_release_branch() -> None:
    ci = yaml.safe_load((REPO / ".github/workflows/ci.yml").read_text())
    assert "release/**" in ci[True]["push"]["branches"]


def test_refire_still_ignores_release_branch_ci() -> None:
    assert _refire()[True]["workflow_run"]["branches"] == ["main"]


# ── only a version the runtime released starts a release ──────────────────────────────────────

EVENTS = ("repository_dispatch", "workflow_dispatch")
RELEASE_TAG = "seamd-v" + DRY_RUN_VERSION


def _assert_nothing_happened(r: dict, reads: bool) -> None:
    """Refused, no commit, no tag, and the job never got as far as the token that can write."""
    assert r["failed"], _why(r)
    assert r["origin_head"] == r["base"] and r["origin_tags"] == []
    assert r["origin_branches"] == ["main"]
    assert "uses:app" not in r["ran"], (
        "the write token was minted for a refused version"
    )
    assert ("uses:rt" in r["ran"]) is reads, r["ran"]
    assert not any(n in r["ran"] for n in WRITES)


@pytest.mark.parametrize(
    "text",
    [
        "$(touch MARK)",
        "`touch MARK`",
        '1.2.3"; touch MARK; "',
        "1.2.3'; touch MARK; '",
        "1.2.3\ntouch MARK",
        "1.2.3\nversion=9.9.9",
        "1.2.3\n",
        "\n1.2.3",
        "1.2.3 ",
        "1.2.3;touch MARK",
        "1.2.3-$(touch${IFS}MARK)",
        "a[$(touch MARK)].2.3",
        "--help",
        "../1.2.3",
        "vv1.2.3",
        "1.2",
        "1.2.3.4",
        "01.2.3",
        "1.2.3-rc.1",
        "1.2.\u0663",
        "",
    ],
)
def test_a_text_that_is_not_a_version_runs_nothing(text: str, tmp_path: Path) -> None:
    mark = tmp_path / "ran-it"
    version = text.replace("MARK", str(mark))
    r = _dry_run(tmp_path, contract_exit=0, version=version)
    assert not mark.exists(), "the version text was run as a command"
    _assert_nothing_happened(r, reads=False)


@pytest.mark.parametrize("event", EVENTS)
@pytest.mark.parametrize(
    "tags",
    [
        (),
        (RELEASE_TAG + "1",),  # the endpoint finds it by prefix; it is another version
        (RELEASE_TAG + "-rc.1",),
        ("seam-verify-v" + DRY_RUN_VERSION,),
        ("seamd-v0.1.0",),
    ],
)
def test_a_version_the_runtime_did_not_release_is_refused(
    tags: tuple[str, ...], event: str, tmp_path: Path
) -> None:
    r = _dry_run(tmp_path, contract_exit=0, runtime_tags=tags, event=event)
    _assert_nothing_happened(r, reads=True)
    assert "has no release tag" in _why(r)


@pytest.mark.parametrize("event", EVENTS)
def test_no_answer_from_the_runtime_is_a_refusal(event: str, tmp_path: Path) -> None:
    r = _dry_run(tmp_path, contract_exit=0, runtime_api_fails=99, event=event)
    _assert_nothing_happened(r, reads=True)
    assert "No answer, no release" in _why(r)
    assert r["gh"].count("matching-refs") == 3, "a short outage deserves a second try"


@pytest.mark.parametrize("event", EVENTS)
@pytest.mark.parametrize("prefix", ["seamd-v", "v"])
def test_a_released_version_is_tagged(prefix: str, event: str, tmp_path: Path) -> None:
    tags = (prefix + DRY_RUN_VERSION, prefix + DRY_RUN_VERSION + "1")
    r = _dry_run(tmp_path, contract_exit=0, runtime_tags=tags, event=event)
    assert not r["failed"], _why(r)
    assert f"v{DRY_RUN_VERSION}" in r["origin_tags"]


def test_a_short_outage_does_not_lose_the_release(tmp_path: Path) -> None:
    r = _dry_run(tmp_path, contract_exit=0, runtime_api_fails=2)
    assert not r["failed"], _why(r)
    assert f"v{DRY_RUN_VERSION}" in r["origin_tags"]


def test_a_leading_v_is_tolerated(tmp_path: Path) -> None:
    tags = (RELEASE_TAG,)
    r = _dry_run(
        tmp_path, contract_exit=0, version=f"v{DRY_RUN_VERSION}", runtime_tags=tags
    )
    assert not r["failed"], _why(r)
    assert sorted(r["origin_tags"]) == [f"go/v{DRY_RUN_VERSION}", f"v{DRY_RUN_VERSION}"]


def test_the_question_is_asked_with_a_token_that_can_only_read_the_runtime() -> None:
    steps = _steps()
    mint = steps[_at("rt")]["with"]
    assert mint["repositories"] == "seam-runtime"
    assert {k: v for k, v in mint.items() if k.startswith("permission-")} == {
        "permission-contents": "read"
    }
    assert _at("v") < _at("rt") < _at("released") < _at("app")
    asked = steps[_at("v")]["env"][
        "ASKED"
    ]  # the payload and the manual input take the same path
    assert "client_payload.version" in asked and "inputs.version" in asked
    assert "steps.rt.outputs.token" in steps[_at("released")]["env"]["GH_TOKEN"]
    for i in (_at("v"), _at("rt"), _at("released")):
        assert "if" not in steps[i] and "continue-on-error" not in steps[i]


@pytest.mark.parametrize("event", EVENTS)
@pytest.mark.parametrize(
    ("version", "main_version", "sdk_tags", "why"),
    [
        ("1.9.0", "1.10.0", (), "would go backwards"),
        ("1.10.0", "2.0.0", (), "would go backwards"),
        ("1.10.0", "1.10.0", ("v1.10.0", "go/v1.10.0"), "already tagged"),
        ("1.10.0", "1.9.0", ("v1.10.0",), "already tagged"),
        ("1.10.0", "1.9.0", ("go/v1.10.0",), "already tagged"),
    ],
)
def test_a_version_that_is_not_new_is_refused(
    version: str, main_version: str, sdk_tags: tuple, why: str, event: str, tmp_path: Path
) -> None:
    r = _dry_run(
        tmp_path, 0, version, event=event, main_version=main_version, sdk_tags=sdk_tags
    )
    assert r["failed"] and list(r["errors"]) == ["The version must be new here"], _why(r)
    assert why in _why(r)
    assert r["origin_head"] == r["base"] and sorted(r["origin_tags"]) == sorted(sdk_tags)
    assert r["origin_branches"] == ["main"] and "issue create" not in r["gh"]


@pytest.mark.parametrize(
    ("main_version", "sdk_tags"),
    [
        ("1.9.0", ("v1.9.0", "go/v1.9.0")),
        ("1.10.0", ()),  # a re-run after the release commit reached main
        ("1.9.0", ("v1.10.0-rc.1", "v11.10.0", "v1.10.01")),
    ],
)
def test_a_new_version_is_released(main_version: str, sdk_tags: tuple, tmp_path: Path) -> None:
    r = _dry_run(tmp_path, 0, "1.10.0", main_version=main_version, sdk_tags=sdk_tags)
    assert not r["failed"], _why(r)
    assert {"v1.10.0", "go/v1.10.0"} <= set(r["origin_tags"])


@pytest.mark.parametrize(
    ("version", "git_fails", "ok"),
    [("2.0.0", "", True), ("1.5.0", "", False), ("2.0.0", "ls-remote", False), ("2.0.0", "fetch", False)],
)
def test_the_new_version_check_asks_origin_and_needs_its_answers(
    version: str, git_fails: str, ok: bool, tmp_path: Path
) -> None:
    """The checkout is behind: it is at 1.0.0, while origin's main is at 2.0.0."""
    origin, wc, bin_dir = tmp_path / "origin", tmp_path / "wc", tmp_path / "bin"

    def git(*a: str, cwd: Path) -> None:
        user = ["-c", "user.name=t", "-c", "user.email=t@t"]
        subprocess.run(["git", *user, *a], cwd=cwd, check=True, capture_output=True)

    (origin / "ts").mkdir(parents=True)
    git("init", "-b", "main", cwd=origin)
    for v in ("1.0.0", "2.0.0"):
        (origin / "ts/package.json").write_text(json.dumps({"version": v}))
        git("add", "-A", cwd=origin)
        git("commit", "-m", v, cwd=origin)
        if not wc.exists():
            git("clone", str(origin), str(wc), cwd=tmp_path)
    bin_dir.mkdir()
    real = shutil.which("git")
    (bin_dir / "git").write_text(
        f'#!/bin/bash\n[ "$1" = "{git_fails}" ] && exit 128\nexec {real} "$@"\n'
    )
    (bin_dir / "git").chmod(0o755)
    r = subprocess.run(
        [REPO / "scripts/check_release_is_new.sh", version],
        cwd=wc,
        env={**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}"},
        capture_output=True,
        text=True,
    )
    assert (r.returncode == 0) == ok, r.stdout + r.stderr


def test_the_version_is_known_to_be_new_before_anything_else_is_done_with_the_checkout() -> None:
    new = _at(name="The version must be new here")
    assert "/checkout@" in _steps()[new - 1]["uses"]
    assert "if" not in _steps()[new] and "continue-on-error" not in _steps()[new]


def test_the_app_tokens_can_only_do_what_the_job_needs() -> None:
    write = _steps()[_at("app")]["with"]
    assert {k: v for k, v in write.items() if k.startswith("permission-")} == {
        "permission-contents": "write"
    }
    for step in (_steps()[_at("rt")], _steps()[_at("app")]):
        assert re.search(r"@[0-9a-f]{40}$", step["uses"]), f"{step['uses']} is not pinned"


def test_no_workflow_puts_an_expression_into_a_script() -> None:
    """An expression is pasted into the script's text before bash reads it. A value belongs in `env:`."""
    found = []
    for wf in sorted((REPO / ".github/workflows").glob("*.y*ml")):
        for job, spec in yaml.safe_load(wf.read_text())["jobs"].items():
            for step in spec.get("steps", []):
                if "${{" in (step.get("run") or ""):
                    found.append(f"{wf.name}: {job}: {step.get('name')}")
    assert found == []
