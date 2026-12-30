# Architecture

## What it answers

"If tj-actions happened again tomorrow, would my pipeline have stopped it?"

You give it a workflow file. It makes a rehearsal copy, swaps in a harmless stand-in for the thing that was attacked, puts in fake secrets, and runs it on GitHub with your real settings still on. Then it shows how far the attack got.

## What exists already (checked 30 Dec 2026)

| Project | What it does | What's left |
|---|---|---|
| GitHub Actions Goat (StepSecurity, 529 stars) | Teaching workflows that are vulnerable on purpose | Its workflows, not yours |
| supply-chain-attack-simulator (RAJANAGORI) | 25 labs with a dashboard | Same |
| actions-supply-chain-demo (magnologan) | tj-actions copy, one weak and one hardened workflow | One attack, its own workflows |
| supply-chain-canary (shumatsumonobu) | Tests whether one runtime sensor notices simulated attacks | One defence; only its search summary read so far |
| SmokedMeat (BoostSecurity, AGPL, 403 stars) | Real attack framework for CI | Shows how deep an attacker gets, not which defence worked |
| arXiv 2601.14455 | Compares 9 static workflow scanners on 2,722 workflows | Static findings only (abstract read, not the full paper) |

**The gap:** nobody found runs past incidents against *your* workflow, and nobody found compares what static scanners said with what then happened. pipeguard-cli could not be read (its page blocked the fetch), so it may cover some of this.

## Which attacks

The first suggestion was tj-actions, event-stream and xz. Only the first one ran in its victims' CI: event-stream went after one wallet app's release build, and xz after SSH servers. So:

| Attack | How it got in | Smallest version |
|---|---|---|
| tj-actions (2025) | A trusted action's version tag was moved to bad code | yes |
| Codecov (2021) | A script that CI downloads and runs was changed | yes |
| npm install script, as in Shai-Hulud (2025) | A dependency runs code during install (its CI behaviour still to be confirmed from a primary source) | yes |
| Ultralytics (2024) | Build cache / `pull_request_target` | later |
| event-stream, xz | Not aimed at CI | listed as "CI checks can't see this", with the reason |

## How a drill runs

```mermaid
flowchart LR
    W[Your workflow file] --> P[plan<br/>which attacks apply?]
    P --> R[rehearsal copy<br/>stand-in + fake secret]
    R --> G[GitHub Actions<br/>your pins, permissions<br/>and runner settings kept]
    G --> E[evidence<br/>one line per stage]
    E --> S[report<br/>stopped at which stage,<br/>by what]
    W --> Z[zizmor, Scorecard] --> S
```

Every drill asks the same first question, **did it run?** What comes next depends on the attack. For tj-actions, the real payload did this ([advisory](https://github.com/advisories/GHSA-mrrh-fwg8-r2c3)):

| Stage | Real attack | Stand-in | What can stop it |
|---|---|---|---|
| Ran | Version tags were moved to a bad commit | The drill moves its own tag to a changed stand-in | Pinning to a commit |
| Reached the internet | Downloaded a script from a gist | Plain request to example.com | An outbound allow-list |
| Reached a secret | Read every secret in the job from the runner's memory | Checks whether a named fake secret is in its environment | Keeping secrets in another job |
| Leaked it | Printed the secrets in the build log | Not copied | Nothing in the workflow, once the first three worked |

An outbound allow-list would have stopped the download, not the leak: the secrets left through the log, not the network.

## Decisions

1. **Stand-ins only.** They write a line saying they ran. They check whether a named fake secret is in their environment and never print it. The internet test is a plain request to example.com with nothing in it. No memory reading, no copied attack code, nothing that spreads.
2. **Fake secrets only.** The tool refuses to build a rehearsal that names a real secret from the original workflow.
3. **Only your own workflows run.** Other people's public workflows can be read, never run.
4. **Everything runs inside this one repo**, with stand-in actions in a subfolder, so no extra repos.
5. **Say what wasn't tested.** Reading secrets from the runner's memory, as tj-actions did, is not copied. A secret used by any step in the job counts as reachable, and the report says that is a rule and not a test.
6. **Silence is not a pass.** A drill only counts as stopped if the clean stand-in left proof that it ran instead. No evidence means "unclear".
7. **The tag always goes back.** The changed stand-in is only reachable through the tag while a drill is running.
8. **No score.** "Never ran, because of the pin" is a fact; "87/100" isn't.

## Results to publish

- For my own workflows: which attacks get in, before and after fixes.
- How often a static warning matched what really happened, and what each kind missed.
- False comfort: drills where every scanner was quiet and the stand-in still got through.

## Threats to the tool itself

| Threat | Answer |
|---|---|
| Someone uses it to attack others | Stand-ins do nothing harmful; it only runs workflows in your own repo |
| A real secret leaks into a rehearsal | Decision 2, plus a test that scans every generated file |
| A crafted workflow file attacks the tool | Safe YAML loading, size limits, no code from the file runs on the laptop |
| A rehearsal gets write access | Read-only token in every generated workflow; if the original has more, the report says so |

## Stack

Python 3.12 command line, pytest, GitHub Actions, a small React page for the report. Free: public repos don't pay for Actions minutes.

## Plan

1. tj-actions drill on two hand-written workflows, one weak and one hardened. If the result isn't clearly different, stop here.
2. Codecov and npm drills.
3. Read real workflow files and build the rehearsal automatically.
4. Run it on my own repos, next to zizmor and Scorecard.
5. Report page, README, limits.
