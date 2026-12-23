# 3. Commands

```
agent-sandbox [-n NAME [--git MODE]] [--profile PROFILE] [--strict] [--gc] [--replace] [-- CMD ARGS...]
agent-sandbox init [--base IMAGE] [--caches LIST]
agent-sandbox trust
agent-sandbox build [--no-cache] [--pull]
agent-sandbox status [--all]
agent-sandbox stop [-n NAME | --all]
agent-sandbox worktree list
agent-sandbox worktree rm NAME [--force] [--delete-branch]
agent-sandbox login [PROFILE] [--preset claude|opencode] [-y]
agent-sandbox logout PROFILE
agent-sandbox profiles
agent-sandbox prune {containers|volumes|images|state|all}... [--orphaned | --all-projects] [--base] [--force] [--dry-run] [-y]
```

The hidden `_init`, `_proxy`, `_session`, `_sessions` and `_ready` subcommands are internal, not user API.

## Run a session (default command)

| Flag | Meaning |
|---|---|
| `-n, --name NAME` | sandbox name (default `default`); each name is an independent sandbox of the project |
| `--git ro\|worktree` | git mode for this invocation only; needs an explicit `-n`; nothing is saved |
| `--profile NAME` | credential profile for this session; overrides config `profile`; `--profile=""` for none |
| `--strict` | refuse to start while unresolved post-session findings exist (also `strict = true`) |
| `--gc` | worktree mode: run `git gc` on the host first (refused while a sandbox of the project runs) |
| `--replace` | stop and replace a running sandbox whose policy, git mode, image or binary is out of date; its other sessions end. With `--git`, a sandbox running in another mode is still refused |
| `-- CMD ARGS...` | the command to run; unknown positional arguments are an error |

What happens, in short (spec 2.4): resolve project, check trust, ensure the worktree (worktree mode), build images if
missing, find or start the sandbox, wait for it to be ready (up to 10 s), exec the command, then run the post-session
scan.

Policy changes: if the config (network, mounts, `readonly`, resources, `idle_timeout`, the `secrets.env` file's
existence, ...) differs from what the running sandbox enforces, new sessions are refused until `agent-sandbox stop -n
NAME`, or you pass `--replace`. A newer image or agent-sandbox binary only produces a warning (the sandbox is "stale").

Ctrl-C during startup cancels it and cleans up what this invocation started. Once the session is running, signals
belong to the session; the wrapper always runs the post-session scan afterwards.

## `init`

Scaffolds `.agent-sandbox/config.toml` and `Containerfile` and trusts them. Refuses if `.agent-sandbox/` exists.
`--base` picks one of `fedora:45`, `debian:12`, `ubuntu:26.04`, `alpine:3`. `--caches` takes `go`, `npm`, `pip`;
without it, presets are detected from `go.mod`/`go.work`, `package.json`, `requirements.txt`/`pyproject.toml`/
`setup.py`/`setup.cfg`/`Pipfile` at the project root; `--caches=` writes none.

## `trust`

Shows a diff of `.agent-sandbox/` against the last approved snapshot with a summary of security-relevant settings, and
asks `y/N`. Needs a terminal.

## `build`

Forces an image build. `--no-cache` drops the build cache. `--pull` refreshes the distribution image and the agent
versions (images keep their tag; stale detection compares image IDs). Gated by trust.

## `status`

Lists this project's sandboxes: name, container ID, state, uptime, sessions, stale marker, git mode. `--all` covers
every project and also lists the home/cache state by logical name.

## `stop`

`stop` stops the default sandbox (or `-n NAME`) now. `stop --all` stops every sandbox of the project, continuing past
failures, printing `stopped NAME` for each.

## `worktree list` and `worktree rm`

`list` shows name, branch, commits ahead of `HEAD`, dirty flag, running state and path. `rm NAME` refuses while the
sandbox runs or the worktree is dirty; `--force` stops it and discards changes. The branch `asb/<name>` is kept unless
`--delete-branch`.

## `login`, `logout`, `profiles`

Manage keychain credential profiles. `login -y` (`--yes`) replaces an existing profile without asking. See [chapter 7](07-credentials.md).

## `prune`

Removes what agent-sandbox leaves behind. See [chapter 8](08-maintenance.md#prune). `prune` with no kind prints help.
