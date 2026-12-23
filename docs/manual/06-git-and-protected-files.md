# 6. Git modes and protected files

## ro mode (default)

The project is read-write; `.git` is read-only. The agent edits files; you review and commit on the host.

## worktree mode

```toml
git = "worktree"
```

or per run: `agent-sandbox -n fix --git worktree -- claude`.

The first time `-n NAME` starts in this mode, agent-sandbox creates (on the host, with hardened git) a worktree on a new
branch `asb/<name>` from `HEAD`, under `~/.local/share/agent-sandbox/worktrees/<project-id>/<name>`. The sandbox mounts
that worktree at its own host path, plus the main `<root>/.git` read-only with narrow writable openings.

What works: commit, amend, rebase, reset, branching under `asb/`, log/diff/blame over all history.
What fails cleanly: `git stash`, tags, branches outside `asb/`, submodule operations, repack/gc.

The agent can move only `asb/*` refs and add loose objects. It cannot alter other branches, config, hooks, packed
history or `alternates`.

- Review: branch `asb/<name>` and `git worktree list` show it on the host immediately.
- The worktree outlives the container; restarting `-n NAME` resumes on it. New host commits are not synced into an
  existing worktree.
- `worktree_copy = [".env.local"]` copies untracked files from the root into a new worktree.
- `git_user_name`/`git_user_email` set the commit identity (conveniences, not security).
- Requirements: `<root>/.git` must be a directory; reftable repositories (`extensions.refStorage=reftable`) are refused.
- `--gc` runs `git gc` first so no unpacked loose objects remain exposed. It refuses while any sandbox of the project
  runs, or if a worktree's admin dir contains a symlink.
- If the worktree directory and git's registration disagree, you get an error suggesting `git worktree prune`; nothing is deleted.
- Remove with `agent-sandbox worktree rm NAME [--force] [--delete-branch]`. `prune` never removes worktrees.

A running sandbox whose git mode differs from the requested one is refused. If the mode comes from the config, stop the
sandbox or pass `--replace`. If it comes from `--git`, `--replace` does not help: use another `-n NAME`, or stop it.

## Built-in read-only deny-list

In both modes these paths, when they exist, are read-only inside the sandbox:

```
.agent-sandbox/   .git (ro mode)   .claude/settings.json   .claude/settings.local.json   .claude/hooks/
.mcp.json   .opencode/   .codex/   .pi/   .envrc   .vscode/   .idea/   .husky/   .pre-commit-config.yaml
lefthook.yml   .lefthook.yml   mise.toml   .mise.toml   .nvim.lua   .exrc
```

plus the directory `core.hooksPath` points to, git config files pulled in by `include.path`/`includeIf` (created empty
if missing, since host git would run what appears there), and everything in your `readonly` list. These are files the
host runs or evaluates without you deliberately running project code.

Rules:

- A deny-list path reached through a symlink (itself or a parent) stops the sandbox from starting, because a bind mount
  would follow it and expose its target.
- `core.hooksPath` and includes are read by parsing git config in Go (never by running git). A `..` below the root
  stops the start.
- **Known gap:** paths that do not exist when the sandbox starts are not protected; the agent can create them.

## Post-session scan

After every session agent-sandbox walks the mounted tree on the host (without following symlinks) and reports:

- any `.git` other than the top-level one (its config could run `core.fsmonitor` when your shell prompt runs `git`).
  Submodule/worktree `.git` files pointing into the protected git dir are not reported;
- deny-list paths that exist but were not overlaid (for example a `.envrc` the agent created);
- deny-list paths reached through a symlinked parent (reported, target not hashed);
- directories it could not read.

`node_modules` and `vendor` are skipped. Findings print as a warning and are recorded in
`~/.local/share/agent-sandbox/state/<project-id>/findings`. They are cumulative: they stay while the path exists,
because a planted `.envrc` would be overlaid read-only in the next sandbox and no longer reported, yet the host would
still run it.

What to do: inspect or delete the reported paths **before** `cd`-ing there, committing or opening an editor. Then
delete the findings file (or the paths) to clear them.

`--strict` (or `strict = true`) refuses to start while the findings file lists paths that still exist.
