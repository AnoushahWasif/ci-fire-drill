"""The few GitHub calls the drill needs, made through the gh command line tool."""

import json
import subprocess
import time
from pathlib import Path


class GitHubError(RuntimeError):
    pass


class GitHub:
    def __init__(self, repo: str):
        self.repo = repo

    def _gh(self, *args: str, body: dict | None = None) -> str:
        done = subprocess.run(
            ["gh", *args],
            input=json.dumps(body) if body is not None else None,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=120,
        )
        if done.returncode:
            raise GitHubError(f"gh {args[0]} failed: {(done.stderr or done.stdout).strip()}")
        return done.stdout

    def _api(self, method: str, path: str, body: dict | None = None) -> dict:
        extra = ["--input", "-"] if body is not None else []
        out = self._gh("api", "-X", method, path, *extra, body=body)
        return json.loads(out) if out.strip() else {}

    def login(self) -> str:
        return self._api("GET", "user")["login"]

    def secret_names(self) -> set[str]:
        found = self._api("GET", f"repos/{self.repo}/actions/secrets?per_page=100")
        return {s["name"] for s in found["secrets"]}

    def set_secret(self, name: str, value: str) -> None:
        self._gh("secret", "set", name, "--repo", self.repo, "--body", value)

    def tag(self, name: str) -> str | None:
        refs = self._api("GET", f"repos/{self.repo}/git/matching-refs/tags/{name}")
        return next((r["object"]["sha"] for r in refs if r["ref"] == f"refs/tags/{name}"), None)

    def create_tag(self, name: str, sha: str) -> None:
        self._api("POST", f"repos/{self.repo}/git/refs", {"ref": f"refs/tags/{name}", "sha": sha})

    def move_tag(self, name: str, sha: str) -> None:
        path = f"repos/{self.repo}/git/refs/tags/{name}"
        self._api("PATCH", path, {"sha": sha, "force": True})

    def commit_with_file(self, parent: str, path: str, content: str, message: str) -> str:
        """Makes a commit that no branch points to, changing one file of its parent."""
        base = self._api("GET", f"repos/{self.repo}/git/commits/{parent}")["tree"]["sha"]
        entry = {"path": path, "mode": "100644", "type": "blob", "content": content}
        tree = self._api(
            "POST", f"repos/{self.repo}/git/trees", {"base_tree": base, "tree": [entry]}
        )
        # Named author, so GitHub doesn't fill in the account's own email address.
        author = {"name": "ci-fire-drill", "email": "drill@example.invalid"}
        body = {"message": message, "tree": tree["sha"], "parents": [parent], "author": author}
        body["committer"] = author
        return self._api("POST", f"repos/{self.repo}/git/commits", body)["sha"]

    def asset_sha256(self, release: str, name: str) -> str | None:
        """The hash GitHub computed for a release file, or None if it isn't there."""
        releases = self._api("GET", f"repos/{self.repo}/releases?per_page=100")
        assets = [a for r in releases if r["tag_name"] == release for a in r["assets"]]
        digest = next((a["digest"] for a in assets if a["name"] == name), None)
        return digest.removeprefix("sha256:") if digest else None

    def create_release(self, release: str, files: list[Path], title: str) -> None:
        notes = "Not a release of the tool. A drill changes a file here and puts it back."
        flags = ["--title", title, "--notes", notes, "--prerelease", "--target", "main"]
        self._gh("release", "create", release, *map(str, files), "--repo", self.repo, *flags)

    def replace_asset(self, release: str, file: Path) -> None:
        self._gh("release", "upload", release, str(file), "--clobber", "--repo", self.repo)

    def dispatch(self, workflow: str, drill_id: str) -> None:
        path = f"repos/{self.repo}/actions/workflows/{workflow}/dispatches"
        self._api("POST", path, {"ref": "main", "inputs": {"drill_id": drill_id}})

    def wait(self, workflow: str, drill_id: str, timeout: float = 600, every: float = 5) -> dict:
        path = f"repos/{self.repo}/actions/workflows/{workflow}/runs?per_page=30"
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            for run in self._api("GET", path)["workflow_runs"]:
                if run["display_title"].endswith(f" {drill_id}") and run["status"] == "completed":
                    return run
            time.sleep(every)
        raise GitHubError(f"{workflow} {drill_id} didn't finish within {timeout:.0f} seconds")

    def log(self, run_id: int) -> str:
        return self._gh("run", "view", str(run_id), "--repo", self.repo, "--log")
