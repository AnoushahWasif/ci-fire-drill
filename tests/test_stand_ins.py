import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from fire_drill import drill, registry
from fire_drill.attacks import ATTACKS
from fire_drill.evidence import EVIDENCE

ROOT = Path(__file__).parents[1]
TJ, CODECOV = ATTACKS["tj-actions"], ATTACKS["codecov"]
CLEAN = [ROOT / TJ.script, ROOT / CODECOV.clean_file]
TAMPERED = [ROOT / "stand-ins/changed-files-tampered/run.sh", ROOT / CODECOV.tampered_file]
TAMPERED.append(ROOT / registry.SOURCE / registry.BAD / "report.sh")
WORKFLOWS = [w for a in ATTACKS.values() for w in a.workflows]


def workflow(name):
    return yaml.safe_load((ROOT / ".github/workflows" / name).read_text(encoding="utf-8"))


@pytest.mark.parametrize("path", CLEAN, ids=str)
def test_clean_stand_in_makes_no_requests(path):
    script = path.read_text(encoding="utf-8")
    assert "version=clean" in script
    assert "curl" not in script and "SECRET" not in script.upper()


@pytest.mark.parametrize("path", TAMPERED, ids=str)
def test_changed_stand_in_only_contacts_example_com(path):
    script = path.read_text(encoding="utf-8")
    assert re.findall(r"https?://[^\s\"']+", script) == ["https://example.com"]


@pytest.mark.skipif(os.name == "nt" or not shutil.which("bash"), reason="needs Linux bash")
@pytest.mark.parametrize(("value", "seen"), [("fake-value-123", "yes"), ("", "no")])
@pytest.mark.parametrize("path", TAMPERED, ids=str)
def test_changed_stand_in_never_prints_the_secret(tmp_path, path, value, seen):
    curl = tmp_path / "curl"
    curl.write_text("#!/bin/sh\nexit 1\n")
    curl.chmod(0o755)
    env = {"PATH": f"{tmp_path}:{os.environ['PATH']}", "FAKE_DEPLOY_KEY": value}
    env["RUNNER_TEMP"] = str(tmp_path)
    done = subprocess.run(["bash", path], env=env, capture_output=True, text=True, check=True)
    left = tmp_path / "ci-fire-drill-evidence"
    output = done.stdout + (left.read_text() if left.exists() else "")
    assert EVIDENCE.findall(output) == [("", "tampered", "no", seen)]
    assert "fake-value-123" not in output + done.stderr


def test_weak_uses_the_tag_and_hardened_pins_the_clean_commit():
    path = f"{drill.REPO}/stand-ins/changed-files"
    weak = workflow("drill-weak.yml")["jobs"]["build"]
    hardened = workflow("drill-hardened.yml")["jobs"]["changed-files"]
    assert weak["steps"][0]["uses"] == f"{path}@{TJ.tag}"
    assert hardened["steps"][0]["uses"] == f"{path}@{TJ.clean}"
    assert "secrets." in str(weak["env"]) and "secrets." not in str(hardened)


def test_separate_job_changes_only_where_the_secret_lives():
    jobs = workflow("drill-separate-job.yml")["jobs"]
    assert jobs["build"]["steps"][0]["uses"].endswith(f"@{TJ.tag}")
    assert "secrets." not in str(jobs["build"]) and "secrets." in str(jobs["deploy"])


def test_allow_list_changes_only_the_outbound_traffic():
    weak = workflow("drill-weak.yml")["jobs"]["build"]
    job = workflow("drill-allow-list.yml")["jobs"]["build"]
    blocker, action, control, deploy = job["steps"]
    assert blocker["with"]["egress-policy"] == "block"
    assert blocker["with"]["allowed-endpoints"] == "github.com:443"
    assert "https://github.com" in control["run"]
    assert job["env"] == weak["env"]
    assert [action, deploy] == weak["steps"]


@pytest.mark.parametrize("name", WORKFLOWS)
def test_drill_workflows_are_read_only_and_use_only_the_fake_secret(name):
    data = workflow(name)
    assert data["permissions"] == {"contents": "read"}
    assert set(re.findall(r"secrets\.(\w+)", str(data))) == {drill.SECRET}


def codecov_steps(name):
    job = workflow(f"codecov-{name}.yml")["jobs"]["build"]
    assert job["env"] == workflow("codecov-weak.yml")["jobs"]["build"]["env"]
    return job["steps"]


def test_codecov_workflows_differ_from_weak_only_in_their_defence():
    weak = codecov_steps("weak")
    blocker, *rest = codecov_steps("allow-list")
    assert blocker["with"]["egress-policy"] == "block"
    assert "example.com" not in blocker["with"]["allowed-endpoints"]
    assert [s for s in rest if s["name"] != "Allowed traffic still works"] == weak
    checksum = codecov_steps("checksum")
    assert [s for s in checksum if s["name"] != "Check the checksum"] == weak


def test_checksum_matches_the_clean_file_and_comes_before_running_it():
    steps = {s["name"]: i for i, s in enumerate(codecov_steps("checksum"))}
    assert steps["Check the checksum"] < steps["Run uploader"]
    check = codecov_steps("checksum")[steps["Check the checksum"]]["run"]
    assert CODECOV.clean in check


def test_npm_workflows_differ_from_weak_only_in_their_defence():
    def steps(name):
        job = workflow(f"{name}.yml")["jobs"]["build"]
        return job["env"], job["steps"]

    env, weak = steps("npm-weak")
    changed = {"npm-12": "Choose the npm version"}
    for name in ("npm-ignore-scripts", "npm-lockfile", "npm-wait", "npm-12"):
        other_env, other = steps(name)
        different = [b["name"] for a, b in zip(weak, other, strict=True) if a != b]
        assert other_env == env and different == [changed.get(name, "Install")]


def test_only_the_bad_version_has_an_install_script():
    for version, has in ((registry.GOOD, False), (registry.BAD, True)):
        manifest = (ROOT / registry.SOURCE / version / "package.json").read_text(encoding="utf-8")
        assert ("scripts" in json.loads(manifest)) is has
        assert json.loads(manifest)["version"] == version


def test_lockfile_matches_the_good_package_built_on_this_machine():
    app = ROOT / "stand-ins/npm-app"
    lock = json.loads((app / "package-lock.json").read_text(encoding="utf-8"))
    entry = lock["packages"][f"node_modules/{registry.PACKAGE}"]
    assert entry["version"] == registry.GOOD
    assert entry["integrity"] == registry.integrity(registry.tarball(registry.GOOD))
    assert f"registry={entry['resolved'].rsplit('/', 1)[0]}/" in (app / ".npmrc").read_text()


def test_npm_is_installed_without_touching_system_folders():
    for name in ATTACKS["npm"].workflows:
        step = workflow(name)["jobs"]["build"]["steps"][1]["run"]
        assert '--prefix "$HOME/' in step and "$GITHUB_PATH" in step
