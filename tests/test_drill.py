from pathlib import Path

import pytest

from fire_drill import drill
from fire_drill.cli import report
from fire_drill.github import GitHubError

BAD = "b" * 40
SCRIPT = Path(__file__).parents[1] / "stand-ins/changed-files-tampered/run.sh"


class FakeGitHub:
    """Resolves the tag when a run starts, the way GitHub does."""

    repo = drill.REPO

    def __init__(self, user="AnoushahWasif", tag=drill.CLEAN_SHA, crash_on=None, blank_log=False):
        self.user, self.tag_sha, self.crash_on, self.blank_log = user, tag, crash_on, blank_log
        self.secrets, self.runs, self.moves, self.head = {drill.SECRET}, {}, [], "main-1"

    def login(self):
        return self.user

    def secret_names(self):
        return self.secrets

    def set_secret(self, name, value):
        self.secrets.add(name)

    def tag(self, name):
        return self.tag_sha

    def create_tag(self, name, sha):
        self.tag_sha = sha

    def move_tag(self, name, sha):
        self.moves.append(sha)
        self.tag_sha = sha

    def commit_with_file(self, parent, path, content, message):
        return BAD

    def dispatch(self, workflow, drill_id):
        self.runs[(workflow, drill_id)] = self.tag_sha

    def wait(self, workflow, drill_id):
        if self.crash_on and drill_id.endswith(self.crash_on):
            raise self.crash_error
        return {
            "id": (workflow, drill_id),
            "conclusion": "success",
            "html_url": "https://example.invalid/run",
            "head_sha": self.head,
        }

    crash_error: BaseException = GitHubError("network gone")

    def log(self, run_id):
        if self.blank_log:
            return ""
        weak = run_id[0] != "drill-hardened.yml"
        sha = self.runs[run_id] if weak else drill.CLEAN_SHA
        ref = drill.TAG if weak else drill.CLEAN_SHA
        line = "clean" if sha == drill.CLEAN_SHA else "tampered internet=yes secret=yes"
        return (
            f"Download action repository '{drill.REPO}@{ref}' (SHA:{sha})\n"
            f"ci-fire-drill evidence: version={line}\n"
        )


def quiet(_):
    pass


def test_same_tag_move_gives_different_results():
    gh = FakeGitHub()
    results = drill.run(gh, SCRIPT, say=quiet)
    assert results["drill-weak.yml"]["verdict"].outcome == "got in"
    assert results["drill-hardened.yml"]["verdict"].outcome == "stopped"
    assert gh.moves == [BAD, drill.CLEAN_SHA]
    text = report(results)
    assert "fake secret in its environment: yes" in text and "Not tested" in text


@pytest.mark.parametrize("error", [GitHubError("network gone"), KeyboardInterrupt()])
def test_tag_goes_back_when_the_attack_round_crashes(error):
    gh = FakeGitHub(crash_on="-attack")
    gh.crash_error = error
    with pytest.raises(type(error)):
        drill.run(gh, SCRIPT, say=quiet)
    assert gh.tag_sha == drill.CLEAN_SHA and BAD in gh.moves


def test_failed_first_round_never_moves_the_tag():
    gh = FakeGitHub(blank_log=True)
    with pytest.raises(drill.DrillError, match="before the attack"):
        drill.run(gh, SCRIPT, say=quiet)
    assert gh.moves == []


def test_refuses_to_run_as_someone_else():
    gh = FakeGitHub(user="someone-else")
    for action in (lambda: drill.run(gh, SCRIPT, say=quiet), lambda: drill.reset(gh)):
        with pytest.raises(drill.DrillError, match="signed in as"):
            action()
    assert gh.moves == [] and gh.runs == {}


def test_refuses_when_the_tag_is_already_moved():
    gh = FakeGitHub(tag=BAD)
    with pytest.raises(drill.DrillError, match="Another drill"):
        drill.run(gh, SCRIPT, say=quiet)
    assert gh.runs == {}


def test_missing_secret_is_an_error_not_a_pass():
    gh = FakeGitHub()
    gh.secrets = set()
    with pytest.raises(drill.DrillError, match="missing"):
        drill.run(gh, SCRIPT, say=quiet)


def test_setup_is_safe_to_repeat():
    gh = FakeGitHub(tag=None)
    drill.setup(gh)
    gh.tag_sha = BAD
    drill.setup(gh)
    assert gh.tag_sha == BAD  # a tag mid-drill is left for reset, not silently moved
