# ci-fire-drill

If the tj-actions attack happened again tomorrow, would your pipeline have stopped it?

This project rehearses past CI attacks on GitHub Actions with harmless stand-ins and a fake secret, and shows how far each one got.

**Status:** the first drill works, on two workflows written for it. It can't test your own workflow yet; that's the next big step.

## The first drill: tj-actions, March 2025

Attackers moved the version tags of a popular action to a bad commit. Every workflow using those tags ran their code without a single line changing in its own repo ([advisory](https://github.com/advisories/GHSA-mrrh-fwg8-r2c3)).

The drill does the same to its own stand-in action. Two workflows do the same job:

- [`drill-weak.yml`](.github/workflows/drill-weak.yml) uses the action by tag, with the secret open to the whole job
- [`drill-hardened.yml`](.github/workflows/drill-hardened.yml) pins the action to a commit and keeps the secret in a separate job

### Result, 31 December 2026

| | Weak | Hardened |
|---|---|---|
| Changed action ran | yes | no, the pin gave it the clean copy |
| Reached the internet | yes | never ran |
| Fake secret in its environment | yes | never ran |
| Run on GitHub | [log](https://github.com/AnoushahWasif/ci-fire-drill/actions/runs/52843613334) | [log](https://github.com/AnoushahWasif/ci-fire-drill/actions/runs/52843617332) |

One drill, about 80 seconds. Raw result: [`results/tj-actions.json`](results/tj-actions.json).

## How it works

```mermaid
sequenceDiagram
    participant T as fire-drill
    participant G as GitHub
    T->>G: run both workflows (clean stand-in)
    T->>G: move the tag to the changed copy
    T->>G: run the same two workflows again
    T->>G: move the tag back
    T->>G: read the logs
    T->>T: stopped, got in, or unclear
```

"Stopped" needs proof: the clean stand-in must say it ran, and GitHub's log must show it downloaded the clean commit. If a log is missing or doesn't add up, the answer is "unclear".

## Run it

Needs Python 3.12, [uv](https://docs.astral.sh/uv/) and the [GitHub CLI](https://cli.github.com/), signed in as the repo's owner.

```sh
uv sync
uv run fire-drill setup   # creates the fake secret and the clean tag
uv run fire-drill run
uv run fire-drill reset   # only if a drill was cut off halfway
```

The repo name is fixed in the code and in both workflows, so a fork has to change it there. A fork also has to set the pinned commit to one of its own.

## Limits

- The hardened workflow has two defences, but only the pin was tested. It stopped the attack first, so the separate job never had to.
- The real attack read secrets from the runner's memory. The stand-in only looks at its own environment, so "no" there wouldn't mean a secret in the same job was safe.
- The real attack leaked secrets by printing them in the build log. The stand-in never prints them.
- A pin only helps if the pinned commit was good. It does nothing about an attack that was already in that commit.

## Structure

- `src/fire_drill/`: the command line tool
- `stand-ins/`: the clean action, and the changed script a drill swaps in
- `.github/workflows/drill-*.yml`: the two workflows under test
- `docs/ARCHITECTURE.md`: design, decisions and threats

## License

MIT
