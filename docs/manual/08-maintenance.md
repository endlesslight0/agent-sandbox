# 8. Maintenance and cleanup

## Lifecycle

1. First run builds images (base, then project image if a Containerfile exists) and starts the sandbox.
2. The sandbox's PID 1 (`_init`) applies network rules, drops privileges and writes a ready marker. The wrapper polls
   it for up to 10 s; on failure it prints the container logs and removes the container.
3. Sessions exec into it. When no session exists for `idle_timeout`, the sandbox exits 0. An exited sandbox is removed
   and recreated on the next run (its logs are printed first if it failed).
4. Parallel invocations are serialized with locks, so five simultaneous runs yield one container.

A session that leaves a background process behind keeps the sandbox from going idle; `stop` ends it.

## Stale sandboxes

A sandbox is **stale** when it runs another agent-sandbox binary or an image whose tag a newer build replaced. It is
still usable (a warning is printed); `stop` or `--replace` picks up the new one. A different *policy* is not tolerated:
see the policy-change rule in [chapter 3](03-commands.md#run-a-session-default-command).

To update agents and the distro: `agent-sandbox build --pull`, then restart the sandbox.

## Inspecting

```sh
agent-sandbox status            # this project's sandboxes
agent-sandbox status --all      # all projects, plus home/cache state
agent-sandbox worktree list
podman logs asb-<project-id>-<name>        # Linux; macOS: container logs ...
```

`_init` logs the applied nftables ruleset to the container logs. Allowlist proxy denials also appear there.

## prune

```sh
agent-sandbox prune all --dry-run          # what this project would lose
agent-sandbox prune all --force            # everything of this project, stopping its sandboxes
agent-sandbox prune all --orphaned         # everything of projects whose directory is gone
agent-sandbox prune images --all-projects --base
```

| Kind | Removes |
|---|---|
| `containers` | stopped sandbox containers (`--force`: also running ones); leftover one-shot helper containers; orphaned staged file copies |
| `volumes` | home and cache state; kept while any container of the project exists |
| `images` | project images; base images only with `--base` |
| `state` | trust approval (you are asked again), scan findings, protected-file baselines |
| `all` | all four |

Scope: this project by default; `--orphaned` selects projects whose root no longer exists; `--all-projects` selects
every project and works outside any project.

Behavior:

- It lists the plan and asks `[y/N]`; without a terminal it needs `--yes` (or `--dry-run`). Home volumes are flagged as
  holding agent state and history.
- It only touches objects carrying agent-sandbox's labels, one by one. Unlabelled objects, even if named like yours,
  are left alone. No global engine prune is ever used.
- Nothing a container uses is removed; the runtime's refusal is reported and the rest continue (non-zero exit).
- Worktrees are never removed, only listed as kept: use `worktree rm`.
- `--orphaned` judges by whether the root exists; a project on an unmounted drive counts as gone, so check the list.
  Volumes from old versions that did not record the root are named and kept by `--orphaned`.
- After confirming, `prune` re-plans under an exclusive lock, so a sandbox started meanwhile keeps what it uses.
- Removing the trust record makes the project untrusted first, so an interrupted removal fails safe.

## Where state lives

| Path | Content |
|---|---|
| `~/.config/agent-sandbox/` | global config, secrets.env, home seed, base overrides |
| `~/.local/share/agent-sandbox/trust/<id>/` | approved hash and snapshot |
| `~/.local/share/agent-sandbox/state/<id>/` | scan findings, baselines |
| `~/.local/share/agent-sandbox/worktrees/<id>/` | worktrees |
| `~/.local/share/agent-sandbox/bin/<hash>/` | staged copies of the binary mounted into sandboxes |
| `~/.local/share/agent-sandbox/volumes/<id>/` | macOS home/cache directories |
| `$XDG_RUNTIME_DIR/agent-sandbox/` | lock files |
