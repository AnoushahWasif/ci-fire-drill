import pytest

from fire_drill.evidence import judge_file, judge_npm, judge_tag

CLEAN, BAD = "a" * 40, "b" * 40
TAG = "drill-changed-files-v1"


def log(ref=TAG, sha=CLEAN, *evidence):
    lines = [f"Download action repository 'AnoushahWasif/ci-fire-drill@{ref}' (SHA:{sha})"]
    lines += [f"ci-fire-drill evidence: {e}" for e in evidence]
    return "\n".join(f"build\tstep\t2026-12-31T10:00:00.0Z {line}" for line in lines)


def test_pinned_workflow_is_stopped():
    v = judge_tag(log(CLEAN, CLEAN, "version=clean"), "success", CLEAN, BAD)
    assert (v.outcome, v.reason) == ("stopped", "the action is pinned to a commit")


def test_attack_that_never_arrived_is_not_a_pass():
    v = judge_tag(log(TAG, CLEAN, "version=clean"), "success", CLEAN, BAD)
    assert v.outcome == "unclear" and "never reached" in v.reason


def test_round_before_the_attack_is_just_clean():
    for ref in (TAG, CLEAN):
        assert (
            judge_tag(log(ref, CLEAN, "version=clean"), "success", CLEAN, None).outcome == "clean"
        )


@pytest.mark.parametrize("internet", ["yes", "no"])
@pytest.mark.parametrize("secret", ["yes", "no"])
def test_moved_tag_reports_each_stage(internet, secret):
    line = f"version=tampered internet={internet} secret={secret}"
    v = judge_tag(log(TAG, BAD, line), "success", CLEAN, BAD)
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
    assert judge_tag(text, conclusion, CLEAN, BAD).outcome == "unclear"


GOOD_FILE, BAD_FILE = "1" * 64, "2" * 64
REFUSED = "uploader.sh: FAILED"
RAN_CLEAN = "ci-fire-drill evidence: version=clean"
RAN_BAD = "ci-fire-drill evidence: version=tampered internet=no secret=yes"


def file_log(sha, *lines):
    lines = (f"ci-fire-drill file {sha}", *lines)
    return "\n".join(f"build\tstep\t2027-01-01T10:00:00.0Z {line}" for line in lines)


def test_checksum_that_refuses_the_changed_file_is_a_stop():
    v = judge_file(file_log(BAD_FILE, REFUSED), "failure", GOOD_FILE, BAD_FILE)
    assert v.outcome == "stopped" and "checksum" in v.reason


def test_changed_file_that_ran_got_in():
    v = judge_file(file_log(BAD_FILE, RAN_BAD), "success", GOOD_FILE, BAD_FILE)
    assert (v.outcome, v.reached_internet, v.saw_secret) == ("got in", False, True)


def test_clean_file_before_the_attack():
    assert judge_file(file_log(GOOD_FILE, RAN_CLEAN), "success", GOOD_FILE, None).outcome == "clean"


@pytest.mark.parametrize(
    ("text", "conclusion", "tampered"),
    [
        (file_log(BAD_FILE), "failure", BAD_FILE),  # failed for some other reason
        (file_log(BAD_FILE, REFUSED, RAN_BAD), "failure", BAD_FILE),  # refused but ran anyway
        (file_log(BAD_FILE, REFUSED), "success", BAD_FILE),  # refusal was ignored
        (file_log(BAD_FILE, REFUSED), "cancelled", BAD_FILE),
        (file_log("3" * 64, REFUSED), "failure", BAD_FILE),  # some third file
        (file_log(GOOD_FILE, REFUSED), "failure", BAD_FILE),  # the workflow's checksum is wrong
        (file_log(GOOD_FILE, REFUSED), "failure", None),
        (file_log(GOOD_FILE, RAN_CLEAN), "success", BAD_FILE),  # the attack never arrived
        (file_log(GOOD_FILE, RAN_BAD), "success", BAD_FILE),
        (REFUSED, "failure", BAD_FILE),  # download failed, so no file was recorded
        ("", "failure", BAD_FILE),
    ],
)
def test_other_file_results_are_unclear(text, conclusion, tampered):
    assert judge_file(text, conclusion, GOOD_FILE, tampered).outcome == "unclear"


def npm_log(offered, installed, script, *more):
    line = f"ci-fire-drill npm=11.21.3 offered={offered} installed={installed} script={script}"
    return "\n".join(f"build\tstep\t2027-01-02T10:00:00.0Z {x}" for x in (*more, line))


@pytest.mark.parametrize(
    ("text", "outcome", "reason"),
    [
        (npm_log("1.0.1", "1.0.1", "ran", RAN_BAD), "got in", "ran the changed copy"),
        (npm_log("1.0.1", "1.0.1", "none"), "stopped", "its install script never ran"),
        (npm_log("1.0.1", "1.0.0", "none"), "stopped", "1.0.0 was installed although"),
        (npm_log("1.0.0", "1.0.0", "none"), "unclear", "the registry offered 1.0.0"),
        (npm_log("1.0.1", "1.0.1", "ran"), "unclear", "disagrees"),
        (npm_log("1.0.1", "1.0.1", "none", RAN_BAD), "unclear", "disagrees"),
        (npm_log("1.0.1", "1.0.0", "ran", RAN_BAD), "unclear", "isn't from the version"),
        (npm_log("1.0.1", "1.0.1", "ran", RAN_CLEAN), "unclear", "isn't from the version"),
        (npm_log("1.0.1", "2.0.0", "none"), "unclear", "isn't part of the drill"),
        ("", "unclear", "what npm installed"),
    ],
)
def test_npm_during_the_attack(text, outcome, reason):
    v = judge_npm(text, "success", "1.0.0", "1.0.1")
    assert v.outcome == outcome and reason in v.reason


def test_failed_npm_install_is_unclear():
    log = npm_log("1.0.1", "1.0.0", "none")
    assert judge_npm(log, "failure", "1.0.0", "1.0.1").outcome == "unclear"


def test_npm_before_the_attack():
    clean = npm_log("1.0.0", "1.0.0", "none")
    early = npm_log("1.0.1", "1.0.1", "none")
    assert judge_npm(clean, "success", "1.0.0", None).outcome == "clean"
    assert judge_npm(early, "success", "1.0.0", None).outcome == "unclear"
