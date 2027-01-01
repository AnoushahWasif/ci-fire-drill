import argparse
import json
import subprocess
import sys
from dataclasses import asdict
from pathlib import Path

from . import drill
from .attacks import ATTACKS
from .github import GitHub, GitHubError


def report(results: dict[str, dict], not_tested: str) -> str:
    lines = []
    for workflow, result in results.items():
        v = result["verdict"]
        lines += ["", f"{workflow}: {v.outcome.upper()} ({v.reason})"]
        if v.outcome == "got in":
            lines.append(f"  reached the internet: {'yes' if v.reached_internet else 'no'}")
            lines.append(f"  fake secret in its environment: {'yes' if v.saw_secret else 'no'}")
        lines.append(f"  {result['url']}")
    return "\n".join([*lines, "", f"Not tested: {not_tested}"])


def main() -> int:
    parser = argparse.ArgumentParser(prog="fire-drill")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("setup", help="create the fake secret and the clean stand-ins")
    commands.add_parser("reset", help="put every stand-in back to its clean copy")
    run = commands.add_parser("run", help="run one drill")
    run.add_argument("attack", choices=ATTACKS)
    run.add_argument("--json", type=Path, help="also save the result to this file")
    args = parser.parse_args()

    gh = GitHub(drill.REPO)
    try:
        if args.command == "setup":
            drill.setup(gh, ATTACKS.values())
            print("Ready.")
        elif args.command == "reset":
            for attack in ATTACKS.values():
                drill.reset(gh, attack)
            print("Every stand-in is back to its clean copy.")
        else:
            attack = ATTACKS[args.attack]
            results = drill.run(gh, attack)
            print(report(results, attack.not_tested))
            if args.json:
                data = {w: {**r, "verdict": asdict(r["verdict"])} for w, r in results.items()}
                args.json.parent.mkdir(parents=True, exist_ok=True)
                text = json.dumps(data, indent=2) + "\n"
                args.json.write_text(text, encoding="utf-8", newline="\n")
            if any(r["verdict"].outcome == "unclear" for r in results.values()):
                return 2
    except (drill.DrillError, GitHubError, OSError, subprocess.TimeoutExpired) as error:
        print(f"Stopped: {error}", file=sys.stderr)
        return 1
    return 0
