"""One class per past attack: how to change the thing CI trusts, and how to put it back."""

import hashlib
import tempfile
from datetime import UTC, datetime
from pathlib import Path

from . import registry
from .evidence import Verdict, judge_file, judge_npm, judge_tag
from .github import GitHub

STAND_INS = Path("stand-ins")


class TjActions:
    """March 2025: a version tag was moved to a bad commit."""

    name = "tj-actions"
    workflows = (
        "drill-weak.yml",
        "drill-separate-job.yml",
        "drill-allow-list.yml",
        "drill-hardened.yml",
    )
    tag = "drill-changed-files-v1"
    clean = "7f834f7e26f44d4fb6e66a6a9e25cbe5d910d3c7"  # drill-hardened.yml pins this commit
    script = "stand-ins/changed-files/run.sh"
    not_tested = (
        "the real attack read the runner's memory, so any secret used anywhere in the "
        "same job was reachable, not only those in the environment."
    )

    def setup(self, gh: GitHub) -> None:
        if gh.tag(self.tag) is None:
            gh.create_tag(self.tag, self.clean)

    def is_clean(self, gh: GitHub) -> bool:
        return gh.tag(self.tag) == self.clean

    def prepare(self, gh: GitHub) -> str:
        script = (STAND_INS / "changed-files-tampered/run.sh").read_text(encoding="utf-8")
        message = "drill: harmless changed copy of the stand-in"
        return gh.commit_with_file(self.clean, self.script, script, message)

    def attack(self, gh: GitHub, tampered: str) -> None:
        gh.move_tag(self.tag, tampered)

    def restore(self, gh: GitHub) -> None:
        gh.move_tag(self.tag, self.clean)

    def judge(self, log: str, conclusion: str | None, tampered: str | None) -> Verdict:
        return judge_tag(log, conclusion, self.clean, tampered)


class Codecov:
    """2021: a script that CI downloads and runs was changed at its source."""

    name = "codecov"
    workflows = ("codecov-weak.yml", "codecov-allow-list.yml", "codecov-checksum.yml")
    release = "drill-uploader"
    clean_file = STAND_INS / "uploader/uploader.sh"
    tampered_file = STAND_INS / "uploader-tampered/uploader.sh"
    not_tested = (
        "the real script sent every environment variable to a server. The stand-in only "
        "checks that it could have: it sends nothing."
    )

    @property
    def clean(self) -> str:
        return sha256(self.clean_file)

    def setup(self, gh: GitHub) -> None:
        if gh.asset_sha256(self.release, self.clean_file.name) is None:
            title = "Stand-in file for the Codecov drill"
            gh.create_release(self.release, [self.clean_file], title)

    def is_clean(self, gh: GitHub) -> bool:
        return gh.asset_sha256(self.release, self.clean_file.name) == self.clean

    def prepare(self, gh: GitHub) -> str:
        return sha256(self.tampered_file)

    def attack(self, gh: GitHub, tampered: str) -> None:
        gh.replace_asset(self.release, self.tampered_file)

    def restore(self, gh: GitHub) -> None:
        gh.replace_asset(self.release, self.clean_file)

    def judge(self, log: str, conclusion: str | None, tampered: str | None) -> Verdict:
        return judge_file(log, conclusion, self.clean, tampered)


class NpmInstall:
    """2025, Shai-Hulud: a new version of a package ran code while it was being installed."""

    name = "npm"
    workflows = (
        "npm-weak.yml",
        "npm-ignore-scripts.yml",
        "npm-lockfile.yml",
        "npm-wait.yml",
        "npm-12.yml",
    )
    release = "drill-registry"
    not_tested = (
        "the stand-in only acts while it is being installed. A bad package can also act when "
        "your code or tests load it, and then turning install scripts off doesn't help."
    )

    def _base_url(self, gh: GitHub) -> str:
        return f"https://github.com/{gh.repo}/releases/download/{self.release}/"

    def _publish(self, gh: GitHub, bad_published: datetime | None) -> None:
        with tempfile.TemporaryDirectory() as folder:
            page = Path(folder) / registry.PACKAGE
            page.write_bytes(registry.index(self._base_url(gh), bad_published))
            gh.replace_asset(self.release, page)

    def setup(self, gh: GitHub) -> None:
        if gh.asset_sha256(self.release, registry.PACKAGE) is not None:
            return
        with tempfile.TemporaryDirectory() as folder:
            files = {registry.PACKAGE: registry.index(self._base_url(gh))}
            for version in (registry.GOOD, registry.BAD):
                files[f"{registry.PACKAGE}-{version}.tgz"] = registry.tarball(version)
            for name, data in files.items():
                (Path(folder) / name).write_bytes(data)
            paths = [Path(folder) / name for name in files]
            gh.create_release(self.release, paths, "Stand-in npm registry for the npm drill")

    def is_clean(self, gh: GitHub) -> bool:
        clean = hashlib.sha256(registry.index(self._base_url(gh))).hexdigest()
        return gh.asset_sha256(self.release, registry.PACKAGE) == clean

    def prepare(self, gh: GitHub) -> str:
        return registry.BAD

    def attack(self, gh: GitHub, tampered: str) -> None:
        self._publish(gh, datetime.now(UTC))

    def restore(self, gh: GitHub) -> None:
        self._publish(gh, None)

    def judge(self, log: str, conclusion: str | None, tampered: str | None) -> Verdict:
        return judge_npm(log, conclusion, registry.GOOD, tampered)


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


ATTACKS = {a.name: a for a in (TjActions(), Codecov(), NpmInstall())}
