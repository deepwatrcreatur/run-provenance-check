# run-provenance-check

A prototype GitHub check that asks: **was this pull request approved by someone who had no part in producing the code?**

GitHub can stop you approving your own pull request, but when an agent opens it, everyone looks independent. In a shared [Coder](https://github.com/coder/coder) workspace it is worse: if Bob joins Alice's workspace and commits, Git records Alice. Bob can then approve his own change under his own name. Background: [The Workspace-Native Forge](https://deepwatrcreatur.github.io/next-gen-code-forge/identity-and-social-graph.html).

**This is an experiment, not a security product.** It has been run in a lab against a fake GitHub, and once on real GitHub with [two test pull requests](https://github.com/deepwatrcreatur/approval-check-demo/pulls?q=is%3Apr). One person approved both. The one whose run they had joined stayed blocked; the other could be merged.

## How it works

1. **Recorder** (`recorder.py`, `routes.py`): a proxy that is the only way to reach Coder. It ties each request to a Coder user, logs it, then forwards it. It refuses anything not on its allowlist, including Coder Desktop, web apps, and MCP.
2. **Sealer** (`record.py`, `disk.py`): once a workspace is stopped, compares the log with Coder's own build list, reads the commit from the disk without running anything on it, and signs a record of the exact code and everyone involved.
3. **Check** (`check.py`, `rules.py`): matches the pull request's code to a record and discounts approvals from anyone in it. Missing, incomplete, or altered records fail.

Someone counts as involved if they started or scheduled the run, connected to the workspace at any time since it was created, or can change its template. That includes Coder owners and template admins, so they can never be the independent approver.

## Run it

Rule, log, and bypass tests need only Python 3 (tested on 3.13):

```sh
python3 -m unittest
```

The lab needs x86-64 Linux with `/dev/kvm`, unprivileged user namespaces, and the tools listed at the top of `lab/up.sh`. Get the Coder binary and Ubuntu image as described in the [earlier Coder test](https://github.com/deepwatrcreatur/next-gen-code-forge/tree/main/docs/experiments/coder-contract).

```sh
LAB=/path/to/empty/dir CODER_BIN=/path/to/coder-agpl UBUNTU_IMG=/path/to/noble-server-cloudimg-amd64.img lab/run.sh
```

It takes about three minutes and ends with `ALL AS EXPECTED`. Delete the lab directory afterwards: it holds test tokens and a signing key.

### On real GitHub

Create a GitHub App with read and write access to checks, commit statuses, contents, and pull requests, and install it on the test repository. `lab/github-runs.sh` produces the two runs. `python3 -m provenance.app` prints a short-lived token for the App; pass it to `provenance.check` as `CHECK_TOKEN`.

Then import `lab/ruleset.json` **on the test repository** and set the App as the source of `independent-approval`. GitHub answers "Invalid integration ids" if the App is not installed on the repository you are editing.

We also tried to [merge with a forged pass](https://github.com/deepwatrcreatur/approval-check-demo/pull/3): a commit status with the same name, posted from a personal token. With the forgery as the only result on the commit, GitHub refused because the check "was not set by the expected GitHub app". This depends on naming the App as the source in the ruleset.

### Keep results up to date

`provenance.watch` looks at every open pull request every 30 seconds and posts a new result when the answer changes: after a review is added, withdrawn, or dismissed, after a push, or when records or identities change. It signs in as the App itself and needs no incoming connections.

```sh
python3 -m provenance.watch --app-id ID --key app.pem --repo OWNER/REPO --records DIR --signers FILE --identities FILE
```

Add `--once` for a single pass.

On real GitHub, it posted an updated result 23 seconds after an approval was withdrawn. The answer was "fail" before and after, and only the explanation changed. A pass turning into a fail has only been tested against the fake GitHub. The watcher reads records from files, not from Postgres.

## What it does not do

- **Stop someone using another person's credentials.** If Alice gives Bob her token, the log says Alice. Coder admins set the test passwords; a real deployment needs single sign-on.
- **See help given outside the system,** such as Bob sending Alice code to paste.
- **Protect against its own operator.** Whoever runs the recorder, holds the signing key, or can delete records can defeat it. List them in `record_admins`. In the lab everything runs as one operating system user; a real deployment must separate them.
- **Say what each person did.** Connecting counts as taking part, even just to look.
- **Handle rebases or squashes.** The pull request's code must match the record exactly.
- **Survive a recorder restart.** Runs in progress are marked incomplete and must be redone.
- **Follow Coder upgrades automatically.** The allowlist was checked against v2.40.4; other versions produce incomplete records.
- **React instantly.** If an approval is withdrawn, the old pass stays until the watcher's next look. If the watcher is stopped or cannot reach GitHub, it stays until the watcher is back.
- **Protect the App or the ruleset.** Anyone with the App's private key can post a pass, and a repository admin can change the rule.

## Long-term roadmap & work queue

See [docs/sandbox-runner-plan.md](docs/sandbox-runner-plan.md) for the planned migration from the Phase 1 Coder proxy to disposable `afo-microvm-worker` guests, PostgreSQL (`pgwire` + `jsonb`) transactional provenance, and `iroh` Ed25519 `NodeId` runner identity. Concrete follow-up tasks live on the orphan `beads-queue` branch (`beads-q list`).
