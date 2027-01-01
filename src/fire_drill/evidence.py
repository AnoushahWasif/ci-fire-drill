"""Turns a finished run's log into a verdict. Anything unexpected is "unclear", never a pass."""

import re
from dataclasses import dataclass

EVIDENCE = re.compile(
    r"(?:^|\s)ci-fire-drill evidence: "
    r"(?:version=(clean)|version=(tampered) internet=(yes|no) secret=(yes|no))\s*$",
    re.MULTILINE,
)
DOWNLOAD = re.compile(
    r"Download action repository 'AnoushahWasif/ci-fire-drill@([^']+)' \(SHA:([0-9a-f]{40})\)"
)
FULL_SHA = re.compile(r"[0-9a-f]{40}")


@dataclass(frozen=True)
class Verdict:
    outcome: str  # "stopped", "got in" or "unclear"; "clean" before the attack
    reason: str
    reached_internet: bool | None = None
    saw_secret: bool | None = None


def unclear(reason: str) -> Verdict:
    return Verdict("unclear", reason)


def judge(log: str, conclusion: str, clean_sha: str, tampered_sha: str | None) -> Verdict:
    if conclusion != "success":
        return unclear(f"the run ended as {conclusion or 'unfinished'}")

    found = set(EVIDENCE.findall(log))
    if not found:
        return unclear("neither stand-in left a line in the log")
    if len(found) > 1:
        return unclear("the log has conflicting evidence lines")

    downloads = set(DOWNLOAD.findall(log))
    if len(downloads) != 1:
        return unclear("the log doesn't show which commit GitHub downloaded")
    ref, sha = downloads.pop()

    clean, _tampered, internet, secret = found.pop()
    if sha != (clean_sha if clean else tampered_sha):
        return unclear("the evidence line and the downloaded commit disagree")
    if not clean:
        return Verdict(
            "got in", f"{ref} now points to the changed copy", internet == "yes", secret == "yes"
        )
    if tampered_sha is None:
        return Verdict("clean", "ran the clean copy")
    if FULL_SHA.fullmatch(ref):
        return Verdict("stopped", "the action is pinned to a commit")
    return unclear("the moved tag never reached this workflow, so nothing was tested")
