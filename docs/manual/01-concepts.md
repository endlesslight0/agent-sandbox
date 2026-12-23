# 1. Concepts

## Threat model

The adversary is the agent. It may be wrong, prompt-injected or overeager. Inside the project it may do anything.
Outside the project it should be able to do as little as possible:

- no access to host secrets (`~/.ssh`, `~/.gnupg`, cloud credentials, other repos, host agent config);
- no way to plant files that the host later runs (git hooks, `.envrc`, editor and hook-framework config);
- no access to the host or LAN by default;
- optionally, no exfiltration (`allowlist` network mode);
- no state shared between the sandboxes of different projects.

Out of scope: kernel or runtime escapes, multi-user setups, Docker, Windows, Intel Macs (spec 1).

## Project, sandbox, session

- **Project root**: from `$PWD`, walk up to the first directory containing a `.git` entry (directory or file). If none,
  `$PWD` itself. Discovery is pure Go; host `git` is never run for it.
- **Project ID**: `<basename>-<8 hex of sha256(absolute root)>`. Two checkouts of one repo are two projects.
- **Sandbox**: one long-lived container (VM on macOS) per project and name. The default name is `default`; use
  `-n NAME` for more. Container name: `asb-<project-id>-<name>`.
- **Session**: one command run inside a sandbox (`agent-sandbox -- claude`). A sandbox can run several sessions.
  Sessions run as your uid with no capabilities and `no-new-privileges`.

The sandbox keeps running between sessions and exits by itself after `idle_timeout` (default 10 minutes) with no
session. Next run starts it again.

## Refused project roots

The root is refused when it is `$HOME` or above it (a dotfiles repo with `~/.git`), when it overlaps agent-sandbox's
config dir, data dir, `$XDG_RUNTIME_DIR`, `~/.ssh` or `~/.gnupg`, or when its path contains `:` or `,` (on macOS also
`=`). Spec 2.1.

## What the agent sees

- The project at its **real host path**, read-write, so error messages and `file:line` links match the host. The cwd
  maps into it.
- A per-project home (`$HOME` has the host user's path) that persists between sandbox restarts: agent settings,
  transcripts, shell history. It is never shared with other projects and is not your real home.
- Optional per-project cache volumes (`go`, `npm`, `pip`).
- An image with git, ripgrep, fd, jq, curl, make, gcc, gh, python3, and the `claude`, `opencode` and `pi` agents baked
  in with auto-update disabled.
- Whatever you list in `mounts`.

Not visible: the rest of your home, your host agent logins, the container runtime socket.

## What is read-only inside the project

`.git` (in `ro` mode), `.agent-sandbox/`, and a deny-list of files the host would run or evaluate without you
deliberately running project code (`.envrc`, `.claude/settings.json`, `.mcp.json`, `.vscode/`, `.husky/`, ...). See
[chapter 6](06-git-and-protected-files.md).

## Trust

`.agent-sandbox/` ships inside the repository, so a hostile repo could ship a config. It is untrusted until you approve
it, and every later change must be approved again. See [chapter 4](04-configuration.md#trust).
