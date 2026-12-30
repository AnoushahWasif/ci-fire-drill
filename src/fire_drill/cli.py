import argparse
import json
import subprocess
import sys
from dataclasses import asdict
from pathlib import Path

from . import drill
from .github import GitHub, GitHubError

TAMPERED = Path("stand-ins/changed-files-tampered/run.sh")


def report(results: dict[str, dict]) -> str:
    lines = []
    for workflow, result in results.items():
        v = result["verdict"]
        lines += ["", f"{workflow}: {v.outcome.upper()} ({v.reason})"]
        if v.outcome == "got in":
            lines.append(f"  reached the internet: {'yes' if v.reached_internet else 'no'}")
            lines.append(f"  fake secret in its environment: {'yes' if v.saw_secret else 'no'}")
        lines.append(f"  {result['url']}")
    lines += [
        "",
        "Not tested: the real attack read the runner's memory, so any secret used",
        "anywhere in the same job was reachable, not only those in the environment.",
    ]
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(prog="fire-drill")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("setup", help="create the fake secret and the clean tag")
    commands.add_parser("reset", help="put the tag back on the clean commit")
    run = commands.add_parser("run", help="run the tj-actions drill")
    run.add_argument("--json", type=Path, help="also save the result to this file")
    args = parser.parse_args()

    gh = GitHub(drill.REPO)
    try:
        if args.command == "setup":
            drill.setup(gh)
            print("Ready.")
        elif args.command == "reset":
            drill.reset(gh)
            print(f"{drill.TAG} is on the clean commit.")
        else:
            results = drill.run(gh, TAMPERED)
            print(report(results))
            if args.json:
                data = {w: {**r, "verdict": asdict(r["verdict"])} for w, r in results.items()}
                args.json.parent.mkdir(parents=True, exist_ok=True)
                args.json.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
            if any(r["verdict"].outcome == "unclear" for r in results.values()):
                return 2
    except (drill.DrillError, GitHubError, OSError, subprocess.TimeoutExpired) as error:
        print(f"Stopped: {error}", file=sys.stderr)
        return 1
    return 0
