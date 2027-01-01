"""Runs the workflows clean, makes the attack, runs them again, and puts everything back."""

import secrets

from .github import GitHub

REPO = "AnoushahWasif/ci-fire-drill"
SECRET = "DRILL_FAKE_DEPLOY_KEY"


class DrillError(RuntimeError):
    pass


def check_owner(gh: GitHub) -> None:
    owner = gh.repo.split("/")[0]
    login = gh.login()
    if login != owner:
        raise DrillError(f"gh is signed in as {login}, but the drill only runs as {owner}")


def setup(gh: GitHub, attacks) -> None:
    check_owner(gh)
    if SECRET not in gh.secret_names():
        gh.set_secret(SECRET, f"fake-not-a-real-key-{secrets.token_hex(8)}")
    for attack in attacks:
        attack.setup(gh)


def reset(gh: GitHub, attack) -> None:
    check_owner(gh)
    attack.restore(gh)
    if not attack.is_clean(gh):
        raise DrillError(f"{attack.name} isn't back to its clean state, run: fire-drill reset")


def _round(gh: GitHub, attack, drill_id: str, tampered: str | None) -> dict[str, dict]:
    for workflow in attack.workflows:
        gh.dispatch(workflow, drill_id)
    results = {}
    for workflow in attack.workflows:
        run = gh.wait(workflow, drill_id)
        results[workflow] = {
            "verdict": attack.judge(gh.log(run["id"]), run["conclusion"], tampered),
            "url": run["html_url"],
            "commit": run["head_sha"],
        }
    return results


def run(gh: GitHub, attack, say=print) -> dict[str, dict]:
    check_owner(gh)
    if SECRET not in gh.secret_names():
        raise DrillError(f"the fake secret {SECRET} is missing, run: fire-drill setup")
    if not attack.is_clean(gh):
        raise DrillError(
            f"{attack.name} isn't in its clean state. Another drill may be running; "
            "if not, run: fire-drill reset (or setup, the first time)"
        )
    drill_id = secrets.token_hex(4)

    say("Before the attack: running every workflow with the clean stand-in")
    before = _round(gh, attack, f"{drill_id}-before", None)
    for workflow, result in before.items():
        if result["verdict"].outcome != "clean":
            raise DrillError(f"{workflow} failed before the attack: {result['verdict'].reason}")

    tampered = attack.prepare(gh)
    say("Attack: swapping in the changed copy and running the same workflows again")
    try:
        attack.attack(gh, tampered)
        after = _round(gh, attack, f"{drill_id}-attack", tampered)
    finally:
        reset(gh, attack)
    say("The clean copy is back")

    for workflow, result in after.items():
        if result["commit"] != before[workflow]["commit"]:
            raise DrillError("main changed during the drill, so the two rounds can't be compared")
        result["before_url"] = before[workflow]["url"]
    return after
