# ci-fire-drill

If the tj-actions attack happened again tomorrow, would your pipeline have stopped it?

This project rehearses past CI attacks on GitHub Actions with harmless stand-ins and a fake secret, and shows how far each one got.

**Status:** the first drill works, on four workflows written for it. It can't test your own workflow yet; that's the next big step.

## The first drill: tj-actions, March 2025

Attackers moved the version tags of a popular action to a bad commit. Every workflow using those tags ran their code without a single line changing in its own repo ([advisory](https://github.com/advisories/GHSA-mrrh-fwg8-r2c3)).

The drill does the same to its own stand-in action. Four workflows do the same job with different defences:

- [`drill-weak.yml`](.github/workflows/drill-weak.yml): none. It uses the action by tag, with the secret open to the whole job
- [`drill-separate-job.yml`](.github/workflows/drill-separate-job.yml): the secret is kept in another job
- [`drill-allow-list.yml`](.github/workflows/drill-allow-list.yml): [Harden-Runner](https://github.com/step-security/harden-runner) blocks all outbound traffic except github.com
- [`drill-hardened.yml`](.github/workflows/drill-hardened.yml): the action is pinned to a commit, and the secret is in another job

### Result, 31 December 2026

| Workflow | Changed action ran | Reached the internet | Fake secret in its environment | Log |
|---|---|---|---|---|
| Weak | yes | yes | yes | [run](https://github.com/AnoushahWasif/ci-fire-drill/actions/runs/52954503285) |
| Separate job | yes | yes | **no** | [run](https://github.com/AnoushahWasif/ci-fire-drill/actions/runs/52954506905) |
| Allow-list | yes | **no** | yes | [run](https://github.com/AnoushahWasif/ci-fire-drill/actions/runs/52954510609) |
| Hardened | **no** | never ran | never ran | [run](https://github.com/AnoushahWasif/ci-fire-drill/actions/runs/52954514064) |

Only the pin kept the changed action out. The other two let it in and each took one thing away from it, so they're a second layer and not a replacement for pinning.

The allow-list workflow also has to load github.com after the attack. It did, so the "no" is the block working and not a dead network.

This is one drill. Raw result: [`results/tj-actions.json`](results/tj-actions.json).

## How it works

```mermaid
sequenceDiagram
    participant T as fire-drill
    participant G as GitHub
    T->>G: run every workflow (clean stand-in)
    T->>G: move the tag to the changed copy
    T->>G: run the same workflows again
    T->>G: move the tag back
    T->>G: read the logs
    T->>T: stopped, got in, or unclear
```

"Stopped" needs proof: the clean stand-in must say it ran, and GitHub's log must show it downloaded the clean commit. If a log is missing or doesn't add up, the answer is "unclear".

## Run it

Needs Python 3.12, [uv](https://docs.astral.sh/uv/) and the [GitHub CLI](https://cli.github.com/), signed in as the repo's owner.

```sh
uv sync
uv run fire-drill setup            # creates the fake secret and the clean stand-ins
uv run fire-drill run tj-actions   # or codecov
uv run fire-drill reset            # only if a drill was cut off halfway
```

The repo name is fixed in the code and in the workflows, so a fork has to change it there. A fork also has to set the pinned commit to one of its own.

## Limits

- A separate job keeps your own secrets away, but GitHub still gives every job a token. Here it is read-only, and the drill doesn't test it.
- The allow-list was tested against one site that isn't on it. An attacker who hosts files on an allowed site would get past it.
- The real attack read secrets from the runner's memory. The stand-in only looks at its own environment, so "no" there wouldn't mean a secret in the same job was safe.
- The real attack leaked secrets by printing them in the build log. The stand-in never prints them.
- A pin only helps if the pinned commit was good. It does nothing about an attack that was already in that commit.

## Structure

- `src/fire_drill/`: the command line tool
- `stand-ins/`: the clean action, and the changed script a drill swaps in
- `.github/workflows/drill-*.yml`: the workflows under test
- `docs/ARCHITECTURE.md`: design, decisions and threats

## License

MIT
