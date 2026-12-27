"""The framing gate can only gate a release if it runs where the repo exists.

`release-on-runtime.yml` refuses to tag when the runtime's wire framing is not one this SDK
implements — it is the one gate that PREVENTS a 0.7.17 rather than reporting one afterwards. It
does that by reading `contract/wire-framing.json` out of the checkout.

It was originally placed before the token mint, on the correct instinct that a refusal should
leave no commit, no tag, and nothing published. But `actions/checkout` has to follow the mint (it
needs the app token), so "before the mint" also meant "before the repo exists". The gate read a
file into an empty working directory, `set -euo pipefail` killed the job, and every release from
2026-08-24 onward failed — four in a row — without the comparison ever running once.

It failed CLOSED, so nothing wrong was published. That is exactly what made it survive: a gate
that always refuses looks, from the outside, like a gate that is working.

These assertions pin the two constraints that were in tension, so the next reorder cannot satisfy
one by breaking the other:

  * the gate runs AFTER checkout   — otherwise it cannot read its own contract file
  * the gate runs BEFORE the stamp — otherwise a refusal arrives after the damage

Run: `python -m pytest scripts/test_release_gate.py -q`
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[1]
RELEASE = REPO / ".github" / "workflows" / "release-on-runtime.yml"

GATE = "The runtime's wire framing must be one this SDK implements"
CHECKOUT = ("actions/checkout", "useblacksmith/checkout")
STAMP = "Bump both packages to the runtime version"
RETITLE = "Retitle CHANGELOG.md's Unreleased heading to this version"
TAG = "Advance main and tag (triggers publish.yml)"
GREEN = "main must be green before anything is tagged"
PUSH = "./scripts/git_push.sh"


def _steps() -> list[dict]:
    return yaml.safe_load(RELEASE.read_text())["jobs"]["release"]["steps"]


def _index(predicate, what: str) -> int:
    for i, step in enumerate(_steps()):
        if predicate(step):
            return i
    raise AssertionError(
        f"{what} is no longer in release-on-runtime.yml — this guard is stale"
    )


def _gate_index() -> int:
    return _index(lambda s: s.get("name") == GATE, f"the framing gate ({GATE!r})")


def _checkout_index() -> int:
    return _index(lambda s: str(s.get("uses", "")).startswith(CHECKOUT), "actions/checkout")


def test_the_framing_gate_runs_after_checkout() -> None:
    """The regression itself: a gate reading a repo file before the repo is cloned."""
    gate, checkout = _gate_index(), _checkout_index()
    assert gate > checkout, (
        f"the framing gate is step {gate}, checkout is step {checkout} — the gate reads "
        "contract/wire-framing.json out of the checkout, so running first means it crashes on a "
        "missing file and fails every release closed, which is what happened on 2026-08-24"
    )


def test_the_framing_gate_runs_before_anything_is_stamped_or_tagged() -> None:
    """The invariant the original ordering was protecting — a refusal must leave nothing behind."""
    gate = _gate_index()
    for name in (STAMP, TAG):
        step = _index(lambda s, n=name: s.get("name") == n, f"the {name!r} step")
        assert gate < step, (
            f"the framing gate is step {gate} but {name!r} is step {step} — a refusal that arrives "
            "after the version is stamped or the tag is pushed is not a gate, it is a report"
        )


def test_the_changelog_retitle_runs_after_the_stamp_and_before_the_tag() -> None:
    """The retitled heading has to name THIS version and land in the SAME commit as the stamp.

    Running before the stamp would retitle against the version this release is replacing, not the
    one it is becoming; running after the tag would retitle a version that was already pushed,
    so the published tag's CHANGELOG.md would still show the stale "## Unreleased" heading.
    """
    stamp = _index(lambda s: s.get("name") == STAMP, f"the stamp step ({STAMP!r})")
    retitle = _index(
        lambda s: s.get("name") == RETITLE, f"the retitle step ({RETITLE!r})"
    )
    tag = _index(lambda s: s.get("name") == TAG, f"the tag step ({TAG!r})")
    assert stamp < retitle < tag, (
        f"stamp is step {stamp}, retitle is step {retitle}, tag is step {tag} — the retitle must "
        "run strictly between the version stamp and the commit+tag step"
    )


def test_the_changelog_retitle_calls_the_tested_script_not_a_reimplementation() -> None:
    """scripts/test_retitle_changelog.sh exercises scripts/retitle_changelog.sh directly — that
    coverage is worthless if the workflow step doesn't actually call that file."""
    step = next(s for s in _steps() if s.get("name") == RETITLE)
    assert "./scripts/retitle_changelog.sh" in step["run"], (
        f"the retitle step no longer calls scripts/retitle_changelog.sh: {step['run']!r} — "
        "a reimplemented inline version would not be covered by test_retitle_changelog.sh"
    )


def test_the_gate_still_reads_a_file_out_of_the_repo() -> None:
    """Guards the guard: the ordering constraint above only matters while this is true.

    If the gate is ever rewritten to take its inputs entirely from the dispatch payload, the
    after-checkout assertion becomes vacuous rather than false — it would keep passing while
    protecting nothing. Failing here forces that rewrite to revisit this file deliberately.
    """
    script = next(s for s in _steps() if s.get("name") == GATE)["run"]
    assert "contract/wire-framing.json" in script, (
        "the framing gate no longer reads contract/wire-framing.json — if that is intentional, "
        "test_the_framing_gate_runs_after_checkout is now asserting nothing and should be revisited"
    )


def test_every_repo_file_the_gate_reads_actually_exists() -> None:
    """The direct form of the failure: FileNotFoundError, from a path nothing checks."""
    script = next(s for s in _steps() if s.get("name") == GATE)["run"]
    paths = set(re.findall(r"open\('([^']+)'\)", script))
    assert paths, (
        "no open('...') call found in the gate — this guard can no longer see its inputs"
    )
    for rel in sorted(paths):
        assert (REPO / rel).is_file(), (
            f"the framing gate reads {rel!r}, which does not exist in the repo — that is the exact "
            "shape of the 2026-08-24 failure, just from a missing file instead of a missing checkout"
        )


# ─── The stale-latch branch, and the manual-release path it must not kill ──────────────────────
#
# `runtime_emits_version` is an adoption latch: while it is false, a dispatch carrying NO
# wire_framing_version is downgraded to a warning and the release tags anyway. Correct ONLY while
# the runtime genuinely does not emit the field.
#
# seam-runtime#418 landed the field on 2026-08-26 and the latch sat false until 2026-09-03 — a week
# in which the one gate that PREVENTS a 0.7.17 could not refuse anything. Nothing watched it.
#
# The check that closes this is NOT a comparison between two fields of wire-framing.json. That was
# the first design and it is circular: the latch and any recorded tracking-issue state go stale
# together, so it would have been green through the entire week. The dispatch is the only witness —
# a payload that CARRIES the field proves the runtime emits it, so a latch reading false at that
# moment is provably stale.
#
# Flipping the latch also has a non-obvious cost, which is why the manual path is pinned here too:
# `workflow_dispatch` has no client_payload, so with the latch true an absent framing version would
# hit the "a field that stopped being emitted is a REGRESSION" branch and refuse EVERY manual run —
# killing the recovery path exactly when it is reached, after the automatic dispatch already failed.
#
# These tests run the gate's REAL script against a synthetic contract file, so they assert
# behaviour (exit codes) rather than the presence of some text in the YAML.


def _gate_script() -> str:
    return next(s for s in _steps() if s.get("name") == GATE)["run"]


def _run_gate(
    *,
    dispatched: str,
    latched: bool,
    supported: int = 2,
    event: str = "repository_dispatch",
    write_contract: bool = True,
) -> subprocess.CompletedProcess:
    """Execute the gate exactly as the workflow does, in a scratch tree we control.

    `write_contract=False` reproduces the 2026-08-24 failure — the gate running where its own
    contract file does not exist — which is the condition it must fail CLOSED on.
    """
    with tempfile.TemporaryDirectory() as tmp:
        contract = Path(tmp) / "contract"
        contract.mkdir()
        if write_contract:
            (contract / "wire-framing.json").write_text(
                json.dumps(
                    {
                        "supported": supported,
                        "runtime_emits_version": latched,
                        "runtime_adoption_issue": "test fixture",
                    }
                )
            )
        return subprocess.run(
            ["bash", "-c", _gate_script()],
            cwd=tmp,
            env={"PATH": os.environ["PATH"], "DISPATCHED": dispatched, "EVENT": event},
            capture_output=True,
            text=True,
        )


def test_a_dispatch_that_carries_the_field_refuses_a_false_latch() -> None:
    """The week-long staleness, caught from the only data that cannot itself go stale."""
    r = _run_gate(dispatched="2", latched=False)
    assert r.returncode == 1, (
        "the dispatch carried wire_framing_version=2 — proof the runtime emits it — while the "
        f"latch read false, and the gate exited {r.returncode} instead of refusing. That is the "
        "2026-08-26..09-03 state, in which an absent field would have been warned past and tagged"
    )
    assert "STALE" in r.stdout, (
        f"the refusal does not say the latch is stale:\n{r.stdout}"
    )


def test_a_manual_run_without_the_input_asks_for_it_instead_of_blaming_the_runtime() -> (
    None
):
    """The regression the latch flip would otherwise have introduced.

    `workflow_dispatch` has no `client_payload`, so DISPATCHED is empty on every manual run. With
    the latch true and no special case, that lands on the "a field that stopped being emitted is a
    REGRESSION" branch — so the documented manual fallback refuses unconditionally, and the operator
    is sent to investigate the runtime when the actual fix is to fill in one input.
    """
    r = _run_gate(dispatched="", latched=True, event="workflow_dispatch")
    assert r.returncode == 1, (
        "a manual run with no framing version must not tag blindly"
    )
    assert "MANUAL release run" in r.stdout, (
        "a manual run with no wire_framing_version got the wrong diagnosis — it should ask for the "
        f"input, not report a runtime regression:\n{r.stdout}"
    )
    assert "REGRESSION" not in r.stdout


def test_a_manual_run_that_supplies_the_input_releases_normally() -> None:
    """The recovery path stays usable — that is the point of the special case above."""
    r = _run_gate(dispatched="2", latched=True, supported=2, event="workflow_dispatch")
    assert r.returncode == 0, (
        f"a manual run supplying the correct framing version exited {r.returncode}; the fallback "
        f"is now unusable, which is worse than the hole it was closing:\n{r.stdout}"
    )


def test_a_manual_run_still_catches_a_framing_mismatch() -> None:
    """The manual path must not become a way around the gate."""
    r = _run_gate(dispatched="3", latched=True, supported=2, event="workflow_dispatch")
    assert r.returncode == 1, (
        "a manual run with the wrong framing version must still refuse"
    )
    assert "WIRE FRAMING MISMATCH" in r.stdout


def test_the_staged_adoption_window_still_works_on_both_paths() -> None:
    """The latch's legitimate use must survive: no field emitted yet, so nothing to be stale about."""
    for event in ("repository_dispatch", "workflow_dispatch"):
        r = _run_gate(dispatched="", latched=False, event=event)
        assert r.returncode == 0, (
            f"a {event} with no wire_framing_version and latch=false exited {r.returncode}; the "
            "staged-adoption window is why the latch exists and must keep warning, not refusing"
        )
        assert "warning" in r.stdout.lower()


def test_a_field_that_stopped_being_emitted_is_still_a_regression() -> None:
    """The branch that already existed, re-pinned now that the latch is actually true."""
    r = _run_gate(dispatched="", latched=True)
    assert r.returncode == 1, (
        "the runtime is known to emit wire_framing_version and the automatic dispatch carried none "
        f"— that is a handshake regression, but the gate exited {r.returncode}"
    )
    assert "REGRESSION" in r.stdout


def test_the_agreeing_case_still_tags() -> None:
    r = _run_gate(dispatched="2", latched=True, supported=2)
    assert r.returncode == 0, (
        f"framing agrees but the gate exited {r.returncode}:\n{r.stdout}"
    )


def test_a_framing_mismatch_still_refuses() -> None:
    r = _run_gate(dispatched="3", latched=True, supported=2)
    assert r.returncode == 1, (
        f"the runtime carries framing v3 and this SDK implements v2; the gate exited {r.returncode}"
    )


def test_a_stale_latch_is_diagnosed_before_a_framing_mismatch() -> None:
    """Both refuse, so this is about the message, not the verdict.

    With latch=false AND a version mismatch, the stale-latch branch fires first and the MISMATCH
    diagnostic never prints. That is deliberate — the latch is the thing that must be fixed before
    the comparison means anything — but it is a two-step diagnosis, so pin it rather than leaving
    the ordering to be rediscovered by whoever hits it during a release.
    """
    r = _run_gate(dispatched="3", latched=False, supported=2)
    assert r.returncode == 1
    assert "STALE" in r.stdout and "WIRE FRAMING MISMATCH" not in r.stdout, (
        "the precedence between the stale-latch and mismatch refusals changed; both still refuse, "
        f"but the operator now sees a different first message:\n{r.stdout}"
    )


def test_a_manual_run_during_staged_adoption_does_not_claim_the_latch_is_stale() -> (
    None
):
    """The stale-latch claim is "the payload proves the RUNTIME emits the field" — false on a manual run.

    `$DISPATCHED` has two sources since the manual fallback gained an input. Only one of them is
    evidence about the runtime. Firing the stale-latch refusal on the other tells an operator to flip
    the latch on no evidence, and every automatic dispatch for the rest of a legitimate staged-adoption
    window then hits the REGRESSION branch — the gate arming itself on a false premise.
    """
    r = _run_gate(dispatched="2", latched=False, supported=2, event="workflow_dispatch")
    assert "STALE" not in r.stdout, (
        "a manual run supplied the framing version by hand and the gate called the latch stale; "
        f"that value is an operator assertion, not proof the runtime emits anything:\n{r.stdout}"
    )
    assert r.returncode == 0, (
        f"a manual release during staged adoption, with a framing version that matches, exited "
        f"{r.returncode}; it should fall through to the comparison:\n{r.stdout}"
    )


def test_a_manual_run_during_staged_adoption_still_catches_a_mismatch() -> None:
    """Falling through must mean comparing, not waving through."""
    r = _run_gate(dispatched="3", latched=False, supported=2, event="workflow_dispatch")
    assert r.returncode == 1 and "WIRE FRAMING MISMATCH" in r.stdout, (
        f"exit={r.returncode}; the manual staged-adoption path must still refuse a mismatch:\n{r.stdout}"
    )


# ─── The YAML plumbing the env-injected tests above cannot see ────────────────────────────────
#
# `_run_gate` injects DISPATCHED and EVENT directly, which is what makes the branch tests fast and
# hermetic — but it means NOTHING above exercises the `${{ ... }}` expressions that populate them.
# Both mutations below were demonstrated to leave all the branch tests green while reintroducing the
# exact defect they exist to prevent:
#
#   * deleting the `wire_framing_version` input declaration
#   * deleting `|| github.event.inputs.wire_framing_version` from the env expression
#
# The second is worse than having no fix at all: DISPATCHED can then never be non-empty on a manual
# run, so the gate tells the operator to set an input it is ignoring, and they loop.


# ── the two release tags reach the remote together, or not at all ──────────────────────────────


def _tag_push_line() -> list[str]:
    """The argv of the step's tag push, as a token list.

    Read out of the step's `run` with comments removed, because this workflow's comments name the
    very flag the assertion below is about — and a guard a comment can satisfy is a search for a
    word someone wrote, not a guard. `scripts/test_yank_gate.py` records this repo hitting that
    hole in both directions inside one week.
    """
    step = _index(lambda s: s.get("name") == TAG, f"the commit+tag step ({TAG!r})")
    body = _steps()[step]["run"]
    lines = [ln.strip() for ln in body.splitlines() if not ln.strip().startswith("#")]
    pushes = [ln for ln in lines if ln.startswith(PUSH) and '"v$VER"' in ln]
    assert len(pushes) == 1, (
        f"expected exactly one tag push in the commit+tag step, found {len(pushes)}: {pushes}. "
        f"If the release grew a second one, this guard covers the wrong line."
    )
    return pushes[0].replace('"', "").split()


def test_the_two_release_tags_are_pushed_atomically() -> None:
    """Half a release is worse than none: `go get` resolves nothing while pip resolves fine.

    The Go module lives in `go/`, and Go resolves a nested module's versions ONLY from `go/vX.Y.Z`
    tags, so both tags have to land for a release to be fetchable in every language. Without
    `--atomic` git updates the refs one at a time and a failure between them leaves `v$VER` pushed
    and `go/v$VER` absent (#109).

    This pins the SHAPE of the argv rather than searching the file for the flag. A substring test
    passes on a comment that merely mentions `--atomic`, and the comment four lines above the push
    does exactly that.
    """
    assert _tag_push_line() == [
        PUSH,
        "--atomic",
        "v$VER",
        "go/v$VER",
    ], _tag_push_line()


def test_both_tags_are_created_before_either_is_pushed() -> None:
    """`--atomic` is only atomic over refs that exist when the push runs.

    Creating a tag, pushing it, then creating the second and pushing that would satisfy the
    assertion above one push at a time while reintroducing exactly the window it closes.
    """
    step = _index(lambda s: s.get("name") == TAG, f"the commit+tag step ({TAG!r})")
    lines = [
        ln.strip()
        for ln in _steps()[step]["run"].splitlines()
        if not ln.strip().startswith("#")
    ]
    tag_idx = [i for i, ln in enumerate(lines) if ln.startswith("git tag")]
    push_idx = [
        i for i, ln in enumerate(lines) if ln.startswith(PUSH) and '"v$VER"' in ln
    ]
    assert len(tag_idx) == 2, f"expected both release tags to be created here: {lines}"
    assert max(tag_idx) < min(push_idx), (
        "a tag is pushed before the other one is created, so the atomic push covers one ref: "
        f"{lines}"
    )


def _gate_step() -> dict:
    return next(s for s in _steps() if s.get("name") == GATE)


def test_the_manual_fallback_declares_a_wire_framing_version_input() -> None:
    wf = yaml.safe_load(RELEASE.read_text())
    # PyYAML is YAML 1.1, so the `on:` key parses as the boolean True. Same defensive form as
    # scripts/test_yank_gate.py, so a YAML-1.2 parser does not turn this into a KeyError.
    on = wf[True] if True in wf else wf["on"]
    inputs = on["workflow_dispatch"]["inputs"]
    assert "wire_framing_version" in inputs, (
        "workflow_dispatch no longer declares wire_framing_version. With runtime_emits_version true "
        "the framing gate refuses a manual run that supplies no framing version, so removing the "
        "input makes the documented manual fallback permanently unusable"
    )


def test_the_gate_reads_the_manual_input_as_well_as_the_dispatch_payload() -> None:
    dispatched = _gate_step()["env"]["DISPATCHED"]
    assert "client_payload.wire_framing_version" in dispatched, (
        f"the gate stopped reading the repository-dispatch payload: {dispatched!r}"
    )
    assert "inputs.wire_framing_version" in dispatched, (
        f"the gate's DISPATCHED expression ({dispatched!r}) no longer falls back to the manual "
        "input, so DISPATCHED can never be non-empty on a workflow_dispatch run — the gate would "
        "ask the operator for an input it then ignores, and refuse on every attempt"
    )


def test_the_gate_can_tell_the_two_trigger_types_apart() -> None:
    """Two branches key on EVENT — the MANUAL diagnosis and the stale-latch scoping.

    Losing it merges the manual and automatic paths: the manual run would be told the runtime
    regressed, and an operator-typed framing version would be read as proof about the runtime.
    """
    assert "github.event_name" in _gate_step()["env"].get("EVENT", ""), (
        "the gate no longer receives github.event_name, so it cannot distinguish an operator-typed "
        "framing version from one the runtime sent — the distinction two of its branches rest on"
    )


def test_the_automatic_release_trigger_is_still_declared() -> None:
    """The stale-latch branch is scoped to `repository_dispatch`, so its reachability now depends on
    this trigger existing. Deleting the trigger would make that branch dead code silently — the same
    shape as the plumbing gaps above, one cell over. (It would also stop all automatic releases, so
    the practical risk is low; this pins the coupling rather than the release path.)
    """
    wf = yaml.safe_load(RELEASE.read_text())
    on = wf[True] if True in wf else wf["on"]
    assert "repository_dispatch" in on, (
        "release-on-runtime.yml no longer declares a repository_dispatch trigger, so the gate's "
        "stale-latch branch — which fires only on that event — can never run"
    )


def test_an_unreadable_contract_file_fails_closed() -> None:
    """The gate must refuse when it cannot read the thing it is comparing against.

    This is the 2026-08-24 failure's condition, and until 2026-09-03 it did not matter much: with
    the latch false, that cell warned and tagged anyway, so `set -e` was not load-bearing. Arming
    the latch changed that. The refusal now rests entirely on `set -e` aborting the `python3`
    substitution — drop the `-e` and `LATCHED` becomes the empty string, which is not "true", so
    the gate takes the staged-adoption branch and **tags a release having read nothing at all**.

    That is the fail-open shape this whole phase exists to close, one cell over from the four
    plumbing cells above, so it is asserted by behaviour rather than by grepping for `set -e`:
    what matters is that the gate refuses, not which shell option makes it.
    """
    for event in ("repository_dispatch", "workflow_dispatch"):
        for dispatched in ("", "2"):
            r = _run_gate(
                dispatched=dispatched, latched=True, event=event, write_contract=False
            )
            assert r.returncode != 0, (
                f"the gate exited 0 with no contract/wire-framing.json to read "
                f"(event={event}, dispatched={dispatched!r}) — it cannot have compared anything, "
                f"so tagging here publishes on an unverified framing:\n{r.stdout}{r.stderr}"
            )


def test_main_must_be_green_before_anything_is_written() -> None:
    """A dispatch on a red main used to stamp, push the release commit and cut both tags, and only
    publish.yml refused. That tag never published and cannot be re-cut, so a re-fired dispatch for
    the same version failed at `git tag`. The green check must run before the stamp, so a refusal
    writes nothing, and it must refuse rather than pass on a red, pending-forever or unreadable ci-ok."""
    green = _index(lambda s: s.get("name") == GREEN, f"the green check ({GREEN!r})")
    stamp = _index(lambda s: s.get("name") == STAMP, f"the stamp step ({STAMP!r})")
    assert green < stamp, f"the green check is step {green}, the stamp is step {stamp}"
    script = _steps()[green]["run"]
    assert 'select(.name == "ci-ok")' in script
    # What it does with each result: test_only_a_list_of_nothing_but_success_is_green.
    assert script.rstrip().endswith("exit 1"), (
        "running out of attempts must be a refusal"
    )
    perms = yaml.safe_load(RELEASE.read_text())["permissions"]
    assert perms.get("checks") == "read", "reading check runs needs checks: read"


@pytest.mark.parametrize("event", ["repository_dispatch", "workflow_dispatch"])
@pytest.mark.parametrize("latched", [True, False])
@pytest.mark.parametrize(
    "text",
    ["0", "02", "-2", "2.0", "v2", " 2", "2 ", "\u0662", "two", "2\n::notice::printed", "$(id)"],
)
def test_a_framing_that_is_no_whole_number_is_refused_and_not_repeated(
    text: str, latched: bool, event: str
) -> None:
    r = _run_gate(dispatched=text, latched=latched, event=event)
    assert r.returncode == 1 and "is not a whole number" in r.stdout
    assert len(r.stdout.splitlines()) == 1 and r.stderr == ""
    if len(text) > 2:
        assert text not in r.stdout


# ── a long list, with the answer at its start ─────────────────────────────────────────────────
# `echo "$LIST" | grep -q x` under pipefail: grep leaves at the first match, echo dies writing the rest,
# and the pipe reports a failure although the line is there. A list longer than a pipe holds shows it.

WAITS = {
    "publish.yml ci-green": lambda: yaml.safe_load((REPO / ".github/workflows/publish.yml").read_text())["jobs"][
        "ci-green"
    ]["steps"][0]["run"],
    "release-on-runtime.yml": lambda: next(s for s in _steps() if s.get("name") == GREEN)["run"],
    "wait_ci_ok.sh": lambda: (REPO / "scripts/wait_ci_ok.sh").read_text(),
}


LONG = "success\n" * 30000


@pytest.mark.parametrize(
    ("listing", "end"),
    [
        (LONG, "green"),
        ("pending\n" + LONG, "Timed out"),
        ("failure\n" + LONG, "is not success"),
        (LONG + "cancelled\npending\n", "is not success"),
        ("success\n\nsuccess\n", "is not success"),  # a run without a result
        ("success\npending\n", "Timed out"),
        ("\n\n", "Timed out"),
        ("", "Timed out"),
    ],
)
@pytest.mark.parametrize("where", WAITS)
def test_only_a_list_of_nothing_but_success_is_green(where: str, listing: str, end: str, tmp_path: Path) -> None:
    """`grep` is broken here: the answer may not come from it, because its own error reads as "not found"."""
    (tmp_path / "list").write_text(listing)
    for name, body in (
        ("gh", f"cat '{tmp_path}/list'"),
        ("sleep", "exit 0"),
        ("git", "echo " + "a" * 40),
        ("grep", "exit 2"),
    ):
        (tmp_path / name).write_text(f"#!/bin/bash\n{body}\n")
        (tmp_path / name).chmod(0o755)
    r = subprocess.run(
        ["bash", "-c", WAITS[where](), "x", "a" * 40, "the commit"],
        env={
            "PATH": f"{tmp_path}:{os.environ['PATH']}",
            "GH_TOKEN": "t",
            "REPO": "o/r",
            "GITHUB_REPOSITORY": "o/r",
            "SHA": "a" * 40,
            "GITHUB_SHA": "a" * 40,
            "CI_WAIT_ATTEMPTS": "2",
            "CI_WAIT_INTERVAL": "0",
        },
        capture_output=True,
        text=True,
    )
    assert (r.returncode == 0) == (end == "green"), r.stdout[-400:] + r.stderr[-400:]
    assert end in r.stdout, r.stdout[-400:]


@pytest.mark.parametrize(
    ("results", "end"),
    [
        (["success"], "green"),
        (["success", "success"], "green"),
        (["success", None], "Timed out"),
        (["success", ""], "is not success"),  # the shell drops empty lines at the end of a list
        (["", "success"], "is not success"),
        ([""], "is not success"),
        ([], "Timed out"),
    ],
)
@pytest.mark.parametrize("where", WAITS)
def test_the_answer_of_the_api_is_read_whole(where: str, results: list, end: str, tmp_path: Path) -> None:
    """The script's own jq filter runs on an answer of the API, so what it prints is tested too."""
    runs = [{"name": "ci-ok", "conclusion": c} for c in results] + [{"name": "other", "conclusion": "failure"}]
    (tmp_path / "answer").write_text(json.dumps({"check_runs": runs}))
    gh = f"""while [ "$1" != --jq ]; do shift; done; exec jq -r "$2" '{tmp_path}/answer'"""
    for name, body in (("gh", gh), ("sleep", "exit 0"), ("git", "echo " + "a" * 40)):
        (tmp_path / name).write_text(f"#!/bin/bash\n{body}\n")
        (tmp_path / name).chmod(0o755)
    r = subprocess.run(
        ["bash", "-c", WAITS[where](), "x", "a" * 40, "the commit"],
        env={
            "PATH": f"{tmp_path}:{os.environ['PATH']}",
            "GH_TOKEN": "t",
            "REPO": "o/r",
            "GITHUB_REPOSITORY": "o/r",
            "SHA": "a" * 40,
            "CI_WAIT_ATTEMPTS": "2",
            "CI_WAIT_INTERVAL": "0",
        },
        capture_output=True,
        text=True,
    )
    assert (r.returncode == 0) == (end == "green"), r.stdout[-400:] + r.stderr[-400:]
    assert end in r.stdout, r.stdout[-400:]


@pytest.mark.parametrize("where", WAITS)
def test_a_list_the_shell_cannot_read_is_not_green(where: str, tmp_path: Path) -> None:
    """The loop that reads the list never runs: nothing was seen, so nothing is green."""
    script = WAITS[where]()
    assert script.count('done <<< "$CONCLUSIONS"') == 1
    for name, body in (("gh", "echo success"), ("sleep", "exit 0"), ("git", "echo " + "a" * 40)):
        (tmp_path / name).write_text(f"#!/bin/bash\n{body}\n")
        (tmp_path / name).chmod(0o755)
    r = subprocess.run(
        ["bash", "-c", script.replace('done <<< "$CONCLUSIONS"', "done < /dev/null"), "x", "a" * 40, "the commit"],
        env={
            "PATH": f"{tmp_path}:{os.environ['PATH']}",
            "GH_TOKEN": "t",
            "REPO": "o/r",
            "GITHUB_REPOSITORY": "o/r",
            "SHA": "a" * 40,
            "CI_WAIT_ATTEMPTS": "2",
            "CI_WAIT_INTERVAL": "0",
        },
        capture_output=True,
        text=True,
    )
    assert r.returncode == 1 and "Timed out" in r.stdout, r.stdout[-400:] + r.stderr[-400:]


def test_no_script_pipes_into_a_grep_that_leaves_early() -> None:
    files = [*(REPO / ".github/workflows").glob("*.y*ml"), *(REPO / "scripts").glob("*.sh"), REPO / "Makefile"]
    assert len(files) > 15
    early = re.compile(r"(?<!\|)\|&?\s*(?:\\\n\s*)?(?:\w+=\S*\s+)*[ef]?grep\s[^|;\n]*?(?<=\s)(?:-[a-zA-Z]*[qmlL]\w*|--quiet|--silent|--max-count|--files-with)")
    assert early.search('echo "$X" | grep -qx a') and early.search("x | grep -i -q a") and early.search("x | \\\n  grep -q a")
    assert early.search("x | grep -e a -q") and early.search("x | LC_ALL=C grep -q a") and early.search("x | grep -m1 a")
    assert not early.search("x | grep -vx a || true") and not early.search('grep -q a <<< "$X"') and not early.search("a || grep -q x f")
    for path in files:
        lines = [line for line in path.read_text().splitlines() if not line.lstrip().startswith("#")]
        found = early.search("\n".join(lines))
        assert not found, f"{path.name}: {found.group()!r}: compare the lines in the shell instead"
