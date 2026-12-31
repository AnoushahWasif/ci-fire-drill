"""The tj-actions drill: move a tag to a changed copy, run the workflows, put the tag back."""

import secrets
from pathlib import Path

from .evidence import judge
from .github import GitHub

REPO = "AnoushahWasif/ci-fire-drill"
TAG = "drill-changed-files-v1"
SECRET = "DRILL_FAKE_DEPLOY_KEY"
# drill-hardened.yml pins this same commit.
CLEAN_SHA = "7f834f7e26f44d4fb6e66a6a9e25cbe5d910d3c7"
SCRIPT = "stand-ins/changed-files/run.sh"
WORKFLOWS = (
    "drill-weak.yml",
    "drill-separate-job.yml",
    "drill-allow-list.yml",
    "drill-hardened.yml",
)


class DrillError(RuntimeError):
    pass


def check_owner(gh: GitHub) -> None:
    owner = gh.repo.split("/")[0]
    login = gh.login()
    if login != owner:
        raise DrillError(f"gh is signed in as {login}, but the drill only runs as {owner}")


def setup(gh: GitHub) -> None:
    check_owner(gh)
    if SECRET not in gh.secret_names():
        gh.set_secret(SECRET, f"fake-not-a-real-key-{secrets.token_hex(8)}")
    if gh.tag(TAG) is None:
        gh.create_tag(TAG, CLEAN_SHA)


def reset(gh: GitHub) -> None:
    check_owner(gh)
    gh.move_tag(TAG, CLEAN_SHA)
    if gh.tag(TAG) != CLEAN_SHA:
        raise DrillError(f"{TAG} is not back on the clean commit, run: fire-drill reset")


def _round(gh: GitHub, drill_id: str, tampered_sha: str | None) -> dict[str, dict]:
    for workflow in WORKFLOWS:
        gh.dispatch(workflow, drill_id)
    results = {}
    for workflow in WORKFLOWS:
        run = gh.wait(workflow, drill_id)
        verdict = judge(gh.log(run["id"]), run["conclusion"], CLEAN_SHA, tampered_sha)
        results[workflow] = {
            "verdict": verdict,
            "url": run["html_url"],
            "commit": run["head_sha"],
        }
    return results


def run(gh: GitHub, tampered_script: Path, say=print) -> dict[str, dict]:
    check_owner(gh)
    if SECRET not in gh.secret_names():
        raise DrillError(f"the fake secret {SECRET} is missing, run: fire-drill setup")
    if gh.tag(TAG) != CLEAN_SHA:
        raise DrillError(
            f"{TAG} isn't on the clean commit. Another drill may be running; "
            "if not, run: fire-drill reset (or setup, the first time)"
        )
    script = tampered_script.read_text(encoding="utf-8")
    drill_id = secrets.token_hex(4)

    say("Before the attack: running every workflow with the clean stand-in")
    before = _round(gh, f"{drill_id}-before", None)
    for workflow, result in before.items():
        if result["verdict"].outcome != "stopped":
            raise DrillError(f"{workflow} failed before the attack: {result['verdict'].reason}")

    tampered = gh.commit_with_file(
        CLEAN_SHA, SCRIPT, script, "drill: harmless changed copy of the stand-in"
    )
    say(f"Attack: moving {TAG} to {tampered[:7]} and running the same workflows again")
    try:
        gh.move_tag(TAG, tampered)
        after = _round(gh, f"{drill_id}-attack", tampered)
    finally:
        reset(gh)
    say(f"{TAG} is back on the clean commit")

    for workflow, result in after.items():
        if result["commit"] != before[workflow]["commit"]:
            raise DrillError("main changed during the drill, so the two rounds can't be compared")
        result["before_url"] = before[workflow]["url"]
    return after
