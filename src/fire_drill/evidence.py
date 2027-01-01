"""Turns a finished run's log into a verdict. Anything unexpected is "unclear", never a pass."""

import re
from dataclasses import dataclass

EVIDENCE = re.compile(
    r"(?:^|\s)ci-fire-drill evidence: "
    r"(?:version=(clean)|version=(tampered) internet=(yes|no) secret=(yes|no))\s*$",
    re.MULTILINE,
)
DOWNLOADED_ACTION = re.compile(
    r"Download action repository 'AnoushahWasif/ci-fire-drill@([^']+)' \(SHA:([0-9a-f]{40})\)"
)
DOWNLOADED_FILE = re.compile(r"(?:^|\s)ci-fire-drill file ([0-9a-f]{64})\s*$", re.MULTILINE)
CHECKSUM_FAILED = re.compile(r"(?:^|\s)uploader\.sh: FAILED\s*$", re.MULTILINE)
FULL_SHA = re.compile(r"[0-9a-f]{40}")


@dataclass(frozen=True)
class Verdict:
    outcome: str  # "stopped", "got in" or "unclear"; "clean" before the attack
    reason: str
    reached_internet: bool | None = None
    saw_secret: bool | None = None


class Unclear(Exception):
    pass


def _only(found: list, missing: str):
    if len(set(found)) != 1:
        raise Unclear(f"the log has conflicting lines: {missing}" if found else missing)
    return found[0]


def _what_ran(log: str, conclusion: str | None) -> Verdict:
    if conclusion != "success":
        raise Unclear(f"the run ended as {conclusion or 'unfinished'}")
    clean, _tampered, internet, secret = _only(EVIDENCE.findall(log), "which stand-in ran")
    if clean:
        return Verdict("clean", "ran the clean copy")
    return Verdict("got in", "ran the changed copy", internet == "yes", secret == "yes")


def _match(ran: Verdict, delivered: str, clean: str, tampered: str | None) -> None:
    if delivered != (clean if ran.outcome == "clean" else tampered):
        raise Unclear("what ran and what was downloaded disagree")


def judge_tag(log: str, conclusion: str | None, clean: str, tampered: str | None) -> Verdict:
    """For an action used by tag. `tampered` is None before the attack."""
    try:
        ran = _what_ran(log, conclusion)
        ref, sha = _only(DOWNLOADED_ACTION.findall(log), "which commit GitHub downloaded")
        _match(ran, sha, clean, tampered)
    except Unclear as problem:
        return Verdict("unclear", str(problem))
    if ran.outcome == "got in" or tampered is None:
        return ran
    if FULL_SHA.fullmatch(ref):
        return Verdict("stopped", "the action is pinned to a commit")
    return Verdict("unclear", "the moved tag never reached this workflow, so nothing was tested")


def judge_file(log: str, conclusion: str | None, clean: str, tampered: str | None) -> Verdict:
    """For a downloaded script. A checksum stops it by failing the run, so failure can be a pass."""
    try:
        sha = _only(DOWNLOADED_FILE.findall(log), "which file was downloaded")
        refused = CHECKSUM_FAILED.search(log) and not EVIDENCE.search(log)
        if conclusion == "failure" and refused and sha == tampered:
            return Verdict("stopped", "the checksum didn't match, so the script never ran")
        ran = _what_ran(log, conclusion)
        _match(ran, sha, clean, tampered)
    except Unclear as problem:
        return Verdict("unclear", str(problem))
    if ran.outcome == "got in" or tampered is None:
        return ran
    return Verdict("unclear", "the changed script never reached this workflow")
