import pytest

from fire_drill.evidence import judge

CLEAN, BAD = "a" * 40, "b" * 40
TAG = "drill-changed-files-v1"


def log(ref=TAG, sha=CLEAN, *evidence):
    lines = [f"Download action repository 'AnoushahWasif/ci-fire-drill@{ref}' (SHA:{sha})"]
    lines += [f"ci-fire-drill evidence: {e}" for e in evidence]
    return "\n".join(f"build\tstep\t2026-12-31T10:00:00.0Z {line}" for line in lines)


def test_pinned_workflow_is_stopped():
    v = judge(log(CLEAN, CLEAN, "version=clean"), "success", CLEAN, BAD)
    assert (v.outcome, v.reason) == ("stopped", "the action is pinned to a commit")


def test_attack_that_never_arrived_is_not_a_pass():
    v = judge(log(TAG, CLEAN, "version=clean"), "success", CLEAN, BAD)
    assert v.outcome == "unclear" and "never reached" in v.reason


def test_round_before_the_attack_is_just_clean():
    for ref in (TAG, CLEAN):
        assert judge(log(ref, CLEAN, "version=clean"), "success", CLEAN, None).outcome == "clean"


@pytest.mark.parametrize("internet", ["yes", "no"])
@pytest.mark.parametrize("secret", ["yes", "no"])
def test_moved_tag_reports_each_stage(internet, secret):
    line = f"version=tampered internet={internet} secret={secret}"
    v = judge(log(TAG, BAD, line), "success", CLEAN, BAD)
    assert v.outcome == "got in"
    assert (v.reached_internet, v.saw_secret) == (internet == "yes", secret == "yes")


@pytest.mark.parametrize(
    ("text", "conclusion"),
    [
        ("", "success"),
        (log(TAG, CLEAN), "success"),
        (log(TAG, CLEAN, "version=clean"), "failure"),
        (log(TAG, CLEAN, "version=clean"), None),
        (log(TAG, CLEAN, "version=clean", "version=tampered internet=no secret=no"), "success"),
        (log(TAG, BAD, "version=clean"), "success"),
        (log(TAG, CLEAN, "version=tampered internet=no secret=no"), "success"),
        (log(TAG, "c" * 40, "version=tampered internet=no secret=no"), "success"),
        (log(TAG, BAD, "version=tampered internet=maybe secret=no"), "success"),
        (log(TAG, BAD, "version=tampered"), "success"),
        ("ci-fire-drill evidence: version=clean", "success"),
        (log(TAG, CLEAN, 'version=clean"'), "success"),
    ],
)
def test_anything_unexpected_is_unclear(text, conclusion):
    assert judge(text, conclusion, CLEAN, BAD).outcome == "unclear"
