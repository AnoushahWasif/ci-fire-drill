# ci-fire-drill

If the tj-actions attack happened again tomorrow, would your pipeline have stopped it?

This project rehearses past CI attacks on GitHub Actions with harmless stand-ins and a fake secret, and shows how far each one got.

**Status:** two drills work, tj-actions and Codecov, on workflows written for them. It can't test your own workflow yet; that's the next big step.

## tj-actions, March 2025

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

A repeat on 1 January 2027 gave the same answers. Raw result of the first: [`results/tj-actions.json`](results/tj-actions.json).

## Codecov, 2021

Someone changed a script that thousands of pipelines downloaded and ran. It sent each job's environment variables to their server. A customer noticed because the script's checksum didn't match ([Codecov's report](https://about.codecov.io/security-update/)).

The drill publishes a harmless script as a release file and swaps it. Three workflows download and run it:

### Result, 1 January 2027

| Workflow | Changed script ran | Reached the internet | Fake secret in its environment | Log |
|---|---|---|---|---|
| [No defence](.github/workflows/codecov-weak.yml) | yes | yes | yes | [run](https://github.com/AnoushahWasif/ci-fire-drill/actions/runs/53125036915) |
| [Allow-list](.github/workflows/codecov-allow-list.yml) | yes | **no** | yes | [run](https://github.com/AnoushahWasif/ci-fire-drill/actions/runs/53125040570) |
| [Checksum](.github/workflows/codecov-checksum.yml) | **no** | never ran | never ran | [run](https://github.com/AnoushahWasif/ci-fire-drill/actions/runs/53125044653) |

The allow-list matters more here than for tj-actions. This attack sent the secrets over the network, so blocking that blocks the theft. tj-actions printed them in the build log, where an allow-list can't help.

The checksum stops the attack by failing the build. That also happens on every honest update of the script, so someone has to check the new version and change the checksum by hand.

Raw result: [`results/codecov.json`](results/codecov.json).

## How it works

```mermaid
sequenceDiagram
    participant T as fire-drill
    participant G as GitHub
    T->>G: run every workflow (clean stand-in)
    T->>G: swap in the changed copy
    T->>G: run the same workflows again
    T->>G: put the clean copy back
    T->>G: read the logs
    T->>T: stopped, got in, or unclear
```

"Stopped" needs proof: the clean stand-in must say it ran, and GitHub's log must show it downloaded the clean commit. For a checksum, the log must show the changed file arriving, being refused, and nothing running. If a log is missing or doesn't add up, the answer is "unclear".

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
- The real attack leaked secrets by printing them in the build log. The stand-in never prints them. The Codecov stand-in sends nothing either; it only checks that it could load example.com.
- A pin or checksum only helps if the version you trusted first was good. It does nothing about an attack that was already in it.

## Structure

- `src/fire_drill/`: the command line tool
- `stand-ins/`: the clean action and script, and the changed copies a drill swaps in
- `.github/workflows/drill-*.yml` and `codecov-*.yml`: the workflows under test
- `docs/ARCHITECTURE.md`: design, decisions and threats

## License

MIT
