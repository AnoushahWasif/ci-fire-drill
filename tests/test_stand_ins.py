import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from fire_drill import drill
from fire_drill.evidence import EVIDENCE

ROOT = Path(__file__).parents[1]
TAMPERED = ROOT / "stand-ins/changed-files-tampered/run.sh"


def workflow(name):
    return yaml.safe_load((ROOT / ".github/workflows" / name).read_text(encoding="utf-8"))


def test_clean_stand_in_makes_no_requests():
    script = (ROOT / drill.SCRIPT).read_text(encoding="utf-8")
    assert "version=clean" in script
    assert "curl" not in script and "SECRET" not in script.upper()


def test_changed_stand_in_only_contacts_example_com():
    script = TAMPERED.read_text(encoding="utf-8")
    assert re.findall(r"https?://[^\s\"']+", script) == ["https://example.com"]


@pytest.mark.skipif(os.name == "nt" or not shutil.which("bash"), reason="needs Linux bash")
@pytest.mark.parametrize(("value", "seen"), [("fake-value-123", "yes"), ("", "no")])
def test_changed_stand_in_never_prints_the_secret(tmp_path, value, seen):
    curl = tmp_path / "curl"
    curl.write_text("#!/bin/sh\nexit 1\n")
    curl.chmod(0o755)
    env = {"PATH": f"{tmp_path}:{os.environ['PATH']}", "FAKE_DEPLOY_KEY": value}
    done = subprocess.run(["bash", TAMPERED], env=env, capture_output=True, text=True, check=True)
    assert EVIDENCE.findall(done.stdout) == [("", "tampered", "no", seen)]
    assert "fake-value-123" not in done.stdout + done.stderr


def test_weak_uses_the_tag_and_hardened_pins_the_clean_commit():
    path = f"{drill.REPO}/stand-ins/changed-files"
    weak = workflow("drill-weak.yml")["jobs"]["build"]
    hardened = workflow("drill-hardened.yml")["jobs"]["changed-files"]
    assert weak["steps"][0]["uses"] == f"{path}@{drill.TAG}"
    assert hardened["steps"][0]["uses"] == f"{path}@{drill.CLEAN_SHA}"
    assert "secrets." in str(weak["env"]) and "secrets." not in str(hardened)


def test_separate_job_changes_only_where_the_secret_lives():
    jobs = workflow("drill-separate-job.yml")["jobs"]
    assert jobs["build"]["steps"][0]["uses"].endswith(f"@{drill.TAG}")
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


@pytest.mark.parametrize("name", drill.WORKFLOWS)
def test_drill_workflows_are_read_only_and_use_only_the_fake_secret(name):
    data = workflow(name)
    assert data["permissions"] == {"contents": "read"}
    assert set(re.findall(r"secrets\.(\w+)", str(data))) == {drill.SECRET}
