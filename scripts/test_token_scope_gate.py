"""Every token asks for exactly what its job needs, and a check without its key never passes on main.

An App token that names no permission gets every permission the App has, and one that names no
repository list by mistake reaches more than the job reads. So each mint in every workflow is listed
here with what it is for. A new one fails this test until it is listed.

Run: `python -m pytest scripts/test_token_scope_gate.py -q`
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[1]
WORKFLOWS = sorted((REPO / ".github" / "workflows").glob("*.y*ml"))
MINT = "actions/create-github-app-token@"
READ, WRITE = {"permission-contents": "read"}, {"permission-contents": "write"}

#: (workflow, job, step id): the one repository it reaches ("" = this one), and what it may do there.
TOKENS = {
    ("ci.yml", "integration", "app"): ("seam-runtime", READ),
    ("ci.yml", "spec-pin", "app"): ("seam-runtime", READ),
    ("ci.yml", "sibling-quotes", "app"): ("seam-adapters", READ),
    # Tells the hub that a shared file changed. POST /dispatches asks for contents write.
    ("golden-dispatch.yml", "notify-hub", "token"): ("seam", WRITE),
    ("release-on-runtime.yml", "release", "rt"): ("seam-runtime", READ),
    ("release-on-runtime.yml", "release", "ad"): ("seam-adapters", READ),
    # Pushes the release commit and its tags.
    ("release-on-runtime.yml", "release", "app"): ("", WRITE),
    ("release-refire.yml", "refire", "rt"): ("seam-runtime", READ),
}


def _jobs(path: Path) -> dict:
    return yaml.safe_load(path.read_text())["jobs"]


def _mints() -> dict:
    mints = {}
    for path in WORKFLOWS:
        for job, spec in _jobs(path).items():
            for step in spec.get("steps", []):
                if step.get("uses", "").startswith(MINT):
                    where = (path.name, job, step.get("id"))
                    assert where not in mints, f"two tokens with one id: {where}"
                    mints[where] = step
    return mints


def test_every_token_asks_for_exactly_what_its_job_needs() -> None:
    found = {}
    for where, step in _mints().items():
        asked = {k: v for k, v in step["with"].items() if k.startswith("permission-")}
        found[where] = (step["with"].get("repositories", ""), asked)
        # An owner without a repository list would reach every repository of the owner.
        assert step["with"].get("owner") == ("zer07labs" if step["with"].get("repositories") else None), where
    assert found == TOKENS


def test_every_action_that_gets_the_key_is_pinned_to_a_commit() -> None:
    for where, step in _mints().items():
        assert re.search(r"@[0-9a-f]{40}$", step["uses"]), f"{where}: {step['uses']} is not pinned"


def test_the_key_goes_to_nothing_but_the_mint() -> None:
    for path in WORKFLOWS:
        whole = yaml.safe_load(path.read_text())
        assert "SEAM_BOT" not in str({k: v for k, v in whole.items() if k != "jobs"}), path.name
        for job, spec in _jobs(path).items():
            assert "SEAM_BOT" not in str({k: v for k, v in spec.items() if k != "steps"}), (path.name, job)
            for step in spec.get("steps", []):
                if step.get("uses", "").startswith(MINT):
                    continue
                for value in re.findall(r"\$\{\{.*?\}\}", str(step)):
                    rest = re.sub(r"secrets\.SEAM_BOT_\w+ != ''", "", value)
                    assert "SEAM_BOT" not in rest, f"{path.name}: {job}: {step.get('name')}"


def test_every_workflow_that_gets_a_token_says_what_its_own_token_may_do() -> None:
    """Without the block, the repository's setting decides, and that can change without a commit."""
    for name in {name for name, _, _ in TOKENS}:
        assert "permissions" in yaml.safe_load((REPO / ".github/workflows" / name).read_text()), name


@pytest.mark.parametrize(
    ("have", "on_main", "code", "output"),
    [
        ("true", "true", 0, "have=true\n"),
        ("true", "false", 0, "have=true\n"),
        ("false", "false", 0, "have=false\n"),
        ("false", "true", 1, ""),
        ("false", "", 1, ""),  # an answer that never came is not a pull request
        ("", "true", 1, ""),
        ("", "false", 1, ""),
        ("yes", "false", 1, ""),
    ],
)
def test_a_missing_key_passes_off_main_and_fails_on_main(
    have: str, on_main: str, code: int, output: str, tmp_path: Path
) -> None:
    out = tmp_path / "out"
    out.touch()
    r = subprocess.run(
        [REPO / "scripts/key_or_skip.sh"],
        env={"PATH": "/usr/bin:/bin", "HAVE": have, "ON_MAIN": on_main, "GITHUB_OUTPUT": str(out)},
        capture_output=True,
        text=True,
    )
    assert (r.returncode, out.read_text()) == (code, output), r.stdout + r.stderr
    assert ("::error::" in r.stdout) == (code == 1)
    assert ("::notice::" in r.stdout) == (output == "have=false\n")


@pytest.mark.parametrize(
    ("workflow", "job"),
    [("ci.yml", "spec-pin"), ("ci.yml", "sibling-quotes"), ("golden-dispatch.yml", "notify-hub")],
)
def test_the_jobs_that_need_the_key_ask_the_script(workflow: str, job: str) -> None:
    spec = _jobs(REPO / ".github/workflows" / workflow)[job]
    assert "if" not in spec, "a job that is skipped cannot fail on main"
    [step] = [s for s in spec["steps"] if s.get("run") == "./scripts/key_or_skip.sh"]
    assert step["id"] == "key" and "if" not in step and "continue-on-error" not in step
    asked = "steps.key.outputs.have == 'true'"
    if workflow == "golden-dispatch.yml":  # asks once, and its later steps follow the answer
        assert [s["if"] for s in spec["steps"] if s.get("id") == "changed"] == [asked]
        asked = "steps.changed.outputs.dispatch == 'true'"
    after = [s for s in spec["steps"][spec["steps"].index(step) + 1 :] if s.get("id") != "changed"]
    assert after and {s.get("if") for s in after} == {asked}
    assert step["env"] == {
        "HAVE": "${{ secrets.SEAM_BOT_APP_ID != '' && secrets.SEAM_BOT_PRIVATE_KEY != '' }}",
        "ON_MAIN": "${{ github.repository == 'zer07labs/seam-sdk' && (github.ref == 'refs/heads/main'"
        " || startsWith(github.ref, 'refs/heads/release/')) }}",
    }


# ── the keys that live in an environment ──────────────────────────────────────────────────────

ON_MAIN = (
    "${{ github.repository == 'zer07labs/seam-sdk' && (github.ref == 'refs/heads/main'"
    " || startsWith(github.ref, 'refs/heads/release/')) && 'bot-read' || '' }}"
)
#: Which environment gives a job its keys. Each allows only the refs that job runs on. The keys that only
#: read (CLOUDSMITH_API_KEY, BUF_TOKEN) are in none.
ENVIRONMENTS = {
    ("publish.yml", "npm"): "cloudsmith",
    ("publish.yml", "python"): "cloudsmith",
    ("publish.yml", "publish-verify"): "cloudsmith",
    ("yank.yml", "yank"): "cloudsmith",
    ("publish.yml", "promote-partner"): "cloudsmith-partner",
    ("promote-partner-backfill.yml", "backfill"): "cloudsmith-partner",
    ("registry-drift.yml", "drift"): "cloudsmith-partner",
    ("release-on-runtime.yml", "release"): "bot-release",
    ("release-refire.yml", "refire"): "bot-read",
    ("golden-dispatch.yml", "notify-hub"): "bot-notify",
    # main and a release branch. A pull request, the merge queue and a fork name none.
    ("ci.yml", "spec-pin"): ON_MAIN,
    ("ci.yml", "sibling-quotes"): ON_MAIN,
}


def test_every_job_with_a_key_names_its_environment() -> None:
    named, need = {}, set()
    for path in WORKFLOWS:
        for job, spec in _jobs(path).items():
            if "environment" in spec:
                named[(path.name, job)] = spec["environment"]
            if re.search(r"secrets\.(SEAM_BOT|CLOUDSMITH_PUBLISH|CLOUDSMITH_PARTNER)_", str(spec)):
                need.add((path.name, job))
    assert named == ENVIRONMENTS
    # The live job uses the key only while SEAM_RUNTIME_BUILD_REF is set.
    assert need - set(named) == {("ci.yml", "integration")}
