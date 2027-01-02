import hashlib
import json

import pytest

from fire_drill import drill, registry
from fire_drill.attacks import ATTACKS
from fire_drill.cli import report
from fire_drill.github import GitHubError

TJ, CODECOV, NPM = (ATTACKS[name] for name in ("tj-actions", "codecov", "npm"))
BAD_COMMIT = "b" * 40


class FakeGitHub:
    """Hands out whatever is published when a run starts, the way GitHub does."""

    repo = drill.REPO

    def __init__(self, user="AnoushahWasif", crash=None, blank_log=False):
        self.user, self.crash, self.blank_log = user, crash, blank_log
        self.tag_sha, self.files = TJ.clean, {}
        self.secrets, self.runs = {drill.SECRET}, {}
        for attack in (CODECOV, NPM):
            attack.setup(self)
        self.changes = []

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
        self.changes.append(sha)
        self.tag_sha = sha

    def commit_with_file(self, parent, path, content, message):
        return BAD_COMMIT

    def asset_sha256(self, release, name):
        data = self.files.get(name)
        return hashlib.sha256(data).hexdigest() if data else None

    def create_release(self, release, files, title):
        self.files |= {f.name: f.read_bytes() for f in files}

    def replace_asset(self, release, file):
        self.files[file.name] = file.read_bytes()
        self.changes.append(file.name)

    def dispatch(self, workflow, drill_id):
        self.runs[(workflow, drill_id)] = (self.tag_sha, dict(self.files))

    def _uploader(self, run_id):
        return hashlib.sha256(self.runs[run_id][1]["uploader.sh"]).hexdigest()

    def _refused(self, run_id):
        return run_id[0] == "codecov-checksum.yml" and self._uploader(run_id) != CODECOV.clean

    def wait(self, workflow, drill_id):
        if self.crash and drill_id.endswith("-attack"):
            raise self.crash
        run_id = (workflow, drill_id)
        return {
            "id": run_id,
            "conclusion": "failure" if self._refused(run_id) else "success",
            "html_url": "https://example.invalid/run",
            "head_sha": "main-1",
        }

    def log(self, run_id):
        if self.blank_log:
            return ""
        workflow, (tag, files) = run_id[0], self.runs[run_id]
        bad = "ci-fire-drill evidence: version=tampered internet=yes secret=yes\n"
        good = "ci-fire-drill evidence: version=clean\n"
        if workflow in NPM.workflows:
            offered = json.loads(files[registry.PACKAGE])["dist-tags"]["latest"]
            keeps_good = workflow in ("npm-lockfile.yml", "npm-wait.yml")
            installed = registry.GOOD if keeps_good else offered
            ran = workflow == "npm-weak.yml" and installed == registry.BAD
            line = f"ci-fire-drill npm=11.0.0 offered={offered} installed={installed}"
            return f"{bad if ran else ''}{line} script={'ran' if ran else 'none'}\n"
        if workflow in TJ.workflows:
            pinned = workflow == "drill-hardened.yml"
            sha, ref = (TJ.clean, TJ.clean) if pinned else (tag, TJ.tag)
            first = f"Download action repository '{drill.REPO}@{ref}' (SHA:{sha})\n"
            return first + (good if sha == TJ.clean else bad)
        sha = self._uploader(run_id)
        if self._refused(run_id):
            return f"ci-fire-drill file {sha}\nuploader.sh: FAILED\n"
        return f"ci-fire-drill file {sha}\n" + (good if sha == CODECOV.clean else bad)


def quiet(_):
    pass


@pytest.fixture(params=ATTACKS.values(), ids=ATTACKS)
def attack(request):
    return request.param


@pytest.mark.parametrize(
    ("attack", "stopped"),
    [
        (TJ, {"drill-hardened.yml"}),
        (CODECOV, {"codecov-checksum.yml"}),
        (NPM, set(NPM.workflows) - {"npm-weak.yml"}),
    ],
)
def test_same_attack_gives_different_results(attack, stopped):
    gh = FakeGitHub()
    results = drill.run(gh, attack, say=quiet)
    for workflow, result in results.items():
        assert result["verdict"].outcome == ("stopped" if workflow in stopped else "got in")
    assert len(gh.changes) == 2 and attack.is_clean(gh)
    text = report(results, attack.not_tested)
    assert "fake secret in its environment: yes" in text and "Not tested" in text


@pytest.mark.parametrize("error", [GitHubError("network gone"), KeyboardInterrupt()])
def test_clean_copy_goes_back_when_the_attack_round_crashes(attack, error):
    gh = FakeGitHub(crash=error)
    with pytest.raises(type(error)):
        drill.run(gh, attack, say=quiet)
    assert len(gh.changes) == 2 and attack.is_clean(gh)


def test_half_finished_swap_is_still_put_back(attack, monkeypatch):
    def breaks(gh, tampered):
        gh.tag_sha = None
        gh.files.clear()
        raise GitHubError("upload cut off")

    monkeypatch.setattr(attack, "attack", breaks)
    gh = FakeGitHub()
    with pytest.raises(GitHubError, match="cut off"):
        drill.run(gh, attack, say=quiet)
    assert attack.is_clean(gh)


def test_failed_first_round_never_attacks(attack):
    gh = FakeGitHub(blank_log=True)
    with pytest.raises(drill.DrillError, match="before the attack"):
        drill.run(gh, attack, say=quiet)
    assert gh.changes == []


def test_refuses_to_run_as_someone_else(attack):
    gh = FakeGitHub(user="someone-else")
    for action in (lambda: drill.run(gh, attack, say=quiet), lambda: drill.reset(gh, attack)):
        with pytest.raises(drill.DrillError, match="signed in as"):
            action()
    assert gh.changes == [] and gh.runs == {}


def test_refuses_when_something_is_already_swapped(attack):
    gh = FakeGitHub()
    attack.attack(gh, BAD_COMMIT)
    with pytest.raises(drill.DrillError, match="Another drill"):
        drill.run(gh, attack, say=quiet)
    assert gh.runs == {}


def test_missing_secret_is_an_error_not_a_pass(attack):
    gh = FakeGitHub()
    gh.secrets = set()
    with pytest.raises(drill.DrillError, match="missing"):
        drill.run(gh, attack, say=quiet)


def test_setup_creates_what_is_missing_and_leaves_the_rest():
    gh = FakeGitHub()
    gh.tag_sha = None
    gh.files.clear()
    drill.setup(gh, ATTACKS.values())
    assert all(a.is_clean(gh) for a in ATTACKS.values())
    for attack in ATTACKS.values():
        attack.attack(gh, BAD_COMMIT)
    drill.setup(gh, ATTACKS.values())
    assert not any(a.is_clean(gh) for a in ATTACKS.values())  # reset's job, not setup's
