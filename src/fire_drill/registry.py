"""Builds the files of a tiny npm registry that holds one harmless package."""

import base64
import hashlib
import io
import json
import tarfile
from datetime import UTC, datetime
from pathlib import Path

PACKAGE = "ci-fire-drill-pad"
GOOD, BAD = "1.0.0", "1.0.1"
SOURCE = Path("stand-ins/npm-pad")
# Made up, so a waiting period of a week has an older version to choose.
GOOD_PUBLISHED = datetime(2026, 12, 1, tzinfo=UTC)


def tarball(version: str) -> bytes:
    """Same bytes on every machine, because the lockfile holds this file's hash."""
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for path in sorted((SOURCE / version).iterdir(), key=lambda p: p.name):
            data = path.read_bytes()
            info = tarfile.TarInfo(f"package/{path.name}")
            info.size, info.mode = len(data), 0o644
            tar.addfile(info, io.BytesIO(data))
    return out.getvalue()


def integrity(data: bytes) -> str:
    return "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode()


def index(base_url: str, bad_published: datetime | None = None) -> bytes:
    """What npm reads to choose a version. The bad one is listed only if it has a date."""
    published = {GOOD: GOOD_PUBLISHED}
    if bad_published:
        published[BAD] = bad_published
    versions = {}
    for version in published:
        data = tarball(version)
        manifest = json.loads((SOURCE / version / "package.json").read_text(encoding="utf-8"))
        manifest["hasInstallScript"] = "scripts" in manifest
        manifest["dist"] = {
            "tarball": f"{base_url}{PACKAGE}-{version}.tgz",
            "integrity": integrity(data),
            "shasum": hashlib.sha1(data).hexdigest(),
        }
        versions[version] = manifest
    times = {v: t.strftime("%Y-%m-%dT%H:%M:%S.000Z") for v, t in published.items()}
    page = {
        "name": PACKAGE,
        "dist-tags": {"latest": max(published)},
        "versions": versions,
        "time": {"created": times[GOOD], "modified": max(times.values()), **times},
    }
    return (json.dumps(page, indent=1) + "\n").encode()
