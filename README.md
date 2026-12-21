# agent-sandbox

Run AI coding agents (`claude`, `opencode`, `pi`, ...) in permissive mode inside a per-project rootless podman
container that can see only the project.

The agent may do anything inside the project. Outside it, it should be able to do as little as possible: no host
secrets (`~/.ssh`, cloud credentials, other repos), no way to plant files the host later runs, no access to the host or
LAN by default, and optionally no exfiltration. The design and its reasoning are in
[docs/specs/2026-11-12-agent-sandbox-design.md](docs/specs/2026-11-12-agent-sandbox-design.md).

## Requirements

- Linux with rootless podman 5.0 or newer (developed on Fedora with podman 6, SELinux enforcing)
- the `nf_tables` kernel module (`sudo modprobe nf_tables` if `_init` cannot apply its rules)
- Go 1.27 to build

## Install

For now it's "install from main it's always safe and stable".

```sh
CGO_ENABLED=0 go install k8c.io/agent-sandbox/cmd/agent-sandbox@main
```

`CGO_ENABLED=0` is required: the binary runs inside the sandbox as its init and must be static. Plain `go install`
enables cgo whenever a C compiler is installed, and agent-sandbox refuses to start a sandbox from such a build.

## Development

```sh
make build          # will build a binary to dist/agent-sandbox
make install        # will build a binary to $GOBIN/agent-sandbox
make test           # unit tests
make integration    # real rootless podman; each escape attempt must fail
make lint
```

The integration tests use `AGENT_SANDBOX_CONFIG_DIR` and `AGENT_SANDBOX_DATA_DIR` to keep their state out of yours;
they never change `XDG_*`, which would also move podman's own configuration and image store.

Agents can authenticate through `~/.config/agent-sandbox/secrets.env` (see [Secrets](#secrets)):

```sh
claude setup-token               # on the host, once
printf 'CLAUDE_CODE_OAUTH_TOKEN=%s\n' "<token>" > ~/.config/agent-sandbox/secrets.env
chmod 600 ~/.config/agent-sandbox/secrets.env
```

## Secrets

Each project gets its own home volume, so a `claude login` or `opencode auth login` inside one sandbox does not carry
over to the next, and host logins (`~/.claude`, `~/.config/opencode`, ...) are never mounted. Instead, agent credentials
live in one file, `~/.config/agent-sandbox/secrets.env`, which is passed to every sandbox of every project as
environment variables (`podman run --env-file`):

```sh
# ~/.config/agent-sandbox/secrets.env, one KEY=value per line
CLAUDE_CODE_OAUTH_TOKEN=sk-ant-oat01-...    # from `claude setup-token`, or:
ANTHROPIC_API_KEY=sk-ant-api03-...
OPENAI_API_KEY=sk-...
```

- The file is optional. If it exists it must be a regular file with mode exactly `0600`; otherwise agent-sandbox
  refuses to start and prints the `chmod` to run.
- It is global only. A project's `.agent-sandbox/config.toml` cannot name another env file, and `env` there is for
  non-secret settings: it is part of the repository and shown in the trust prompt.
- It is read when the sandbox container starts. Editing it does not affect a running sandbox; run
  `agent-sandbox stop` (or `--replace`) to pick up new values. Creating or deleting the file changes the sandbox's
  config, so new sessions are refused until it is restarted.
- Values are visible on the host to anyone who can run `podman inspect` as your user.
- Put only what the agents need there. Everything in it is readable by the agent (see
  [Residual risks](#residual-risks)); use narrowly scoped tokens you can revoke, not personal long-lived keys. For
  other credentials a project needs (a kubeconfig, a registry token), prefer a read-only entry in `mounts` scoped to
  that project.

## Usage

```sh
cd ~/src/myproject
agent-sandbox -- claude                  # start (or reuse) the sandbox and run claude in it
agent-sandbox                            # run `command` from the config, or bash -l
echo "fix the tests" | agent-sandbox -- claude -p
agent-sandbox -n feature -- claude       # a second, independent sandbox of the same project
agent-sandbox -n fix --git worktree -- claude   # this run in worktree mode, whatever the config says
```

The first run builds the base image (Fedora by default, with git, ripgrep, gcc, node and the three agents), which
takes a few minutes. The sandbox keeps running between sessions and stops itself after `idle_timeout` (10 minutes) without one.
If the config changes while it runs (network, mounts, `readonly`, resources, ...), new sessions are refused until you
stop it (or pass `--replace`, which stops it and starts a new one, ending its other sessions), so a sandbox never
enforces an older policy.

| Command | |
|---|---|
| `agent-sandbox [-n NAME [--git MODE]] [--strict] [--gc] [--replace] [-- CMD ARGS...]` | run a session; the exit code is the command's; `--replace` replaces a running sandbox whose config, git mode, image or binary is out of date; `--git ro\|worktree` overrides `git` for this run (requires `-n`, never replaces a sandbox running in another mode) |
| `agent-sandbox init [--base IMAGE] [--caches LIST]` | create `.agent-sandbox/{config.toml,Containerfile}` and trust them; `--base` sets `base` in `config.toml`; `--caches go,npm` sets `caches` (default: detected from `go.mod`/`go.work`, `package.json`, `requirements.txt`/`pyproject.toml`/`setup.py`/`setup.cfg`/`Pipfile` at the project root; `--caches=` for none) |
| `agent-sandbox trust` | review `.agent-sandbox/` against the last approved version and approve it |
| `agent-sandbox build [--no-cache] [--pull]` | rebuild images; `--pull` refreshes image and the agents |
| `agent-sandbox status [--all]` | this project's sandboxes (`--all`: every project's, plus volumes) |
| `agent-sandbox stop [-n NAME \| --all]` | stop a sandbox of this project now (`--all`: all of this project's) |
| `agent-sandbox worktree list` | worktree-mode worktrees: branch, commits ahead, dirty, running |
| `agent-sandbox worktree rm NAME [--force] [--delete-branch]` | remove a worktree (the branch stays by default) |
| `agent-sandbox prune KIND... [--orphaned \| --all-projects] [--base] [--force] [--dry-run] [-y]` | remove this project's `containers`, `volumes`, `images`, `state` or `all`; see [Cleaning up](#cleaning-up) |

Inside the sandbox the project is at the same path as on the host, the working directory follows yours, and `$HOME`
is the project's own home volume.

## Configuration

Global: `~/.config/agent-sandbox/config.toml` (always trusted). Project: `<root>/.agent-sandbox/config.toml`. Project
values override global ones; lists are concatenated. Unknown keys are errors.

```toml
base          = "fedora:45"         # fedora:45 (default) | debian:12 | ubuntu:26.04 | alpine:3
command       = ["claude"]          # default command; bash -l if unset
network       = "restricted"        # restricted (default) | open | allowlist
allow_cidrs   = []                  # extra reachable private addresses (e.g. a local registry)
allow_domains = []                  # allowlist mode, on top of the built-in agent API endpoints
git           = "ro"                # ro (default) | worktree
idle_timeout  = "10m"
readonly      = []                  # extra read-only paths, project-relative
worktree_copy = []                  # worktree mode: untracked files copied into a new worktree (.env.local)
env           = {}                  # extra session environment
mounts        = []                  # [{ src = "~/.kube/kind.yaml", dst = "~/.kube/config", ro = true }]
caches        = ["go"]              # go | npm | pip: per-project cache volumes
resources     = { memory = "8g", cpus = 4, pids = 4096 }
strict        = false               # refuse to start while scan findings are unresolved
git_user_name  = ""                 # worktree mode commit identity, default "agent-sandbox (<name>)"
git_user_email = ""                 # default "agent-sandbox@localhost"
```

`allow_case_insensitive_fs = true` is **global only** (`~/.config/agent-sandbox/config.toml`) and off by default. On
macOS, where the default APFS volume is case-insensitive, a differently cased write (`.ENVRC`) can modify a
read-only-protected file (`.envrc`). agent-sandbox refuses to start when the project, the worktree, the main `.git` or
a read-write `mounts` source is on a case-insensitive volume, unless this opt-in is set. With the opt-in, protected
files are hashed before each session and changes are reported afterwards; each mounted tree (the project root or each
worktree) keeps its own baseline, and the post-session scan matches the deny-list and nested `.GIT` case-insensitively.
Deleting the findings file after reviewing accepts the current protected-file state as the next baseline. A project
config setting this key is an error.

`mounts` refuses anything that would undo the sandbox: `/`, `$HOME`, system dirs, `$XDG_RUNTIME_DIR` (the podman
socket), `~/.ssh`, `~/.gnupg`, `~/.config`, podman's storage, parents of the project, and read-write mounts of
dotfiles or `$PATH` directories. On macOS it treats case variants and `/System/Volumes/Data` firmlink spellings of
protected paths, `$HOME`, the config/data/runtime directories, the project and its data dir as the same path;
destination paths are validated canonicalized but returned as the configured clean expanded spelling.

`~/.config/agent-sandbox/home/`, if it exists, is copied into each new home volume (agent settings, a
`.claude.json` with onboarding done, a `.gitconfig`). `~/.config/agent-sandbox/base/<distro>/Containerfile`
(`fedora`, `debian`, `ubuntu` or `alpine`) replaces that built-in base image.

### Project image

`.agent-sandbox/Containerfile` extends the base image for one project. Install packages with the base's package
manager (`dnf`, `apt-get` or `apk`):

```Dockerfile
ARG BASE_IMAGE
FROM ${BASE_IMAGE}
RUN dnf -y install golang && dnf clean all
```

### Trust

`.agent-sandbox/` comes with the repository, so it is untrusted until you approve it. When it is new or changed,
agent-sandbox shows a diff and the security-relevant settings and asks; without a terminal it refuses with
`run 'agent-sandbox trust'`. When `allow_case_insensitive_fs = true` is set in the global config, the prompt also shows
that global opt-in and its consequence (detection after the session instead of prevention). The project image is built
and `config.toml` is read from the approved copy, never from the live directory. Symlinks are not allowed in
`.agent-sandbox/`.

## Network modes

- **restricted** (default): the internet is reachable; the host, the LAN, link-local and private ranges, and the
  host's on-link subnets (including global IPv6 /64s), and every address the host has on any interface, with its
  subnet, are rejected. DNS goes only through pasta's forwarder.
  `allow_cidrs` opens exceptions. Blocked connections fail at once with "No route to host".
- **allowlist**: sessions reach nothing but a proxy on `127.0.0.1:3128` (set as `HTTPS_PROXY`), which allows the
  agents' API and login endpoints plus `allow_domains` (`example.com`, or `*.example.com` for subdomains). There is no
  TLS interception. Tools that ignore the proxy fail. Denied hosts show in `podman logs <container>`.
- **open**: no filtering.

Rules are applied with nftables inside the container's network namespace before any session starts; the session user
has no capabilities and cannot change them.

## Git modes

- **ro** (default): the project is writable, `.git` is read-only. The agent edits files; you stage and commit on the
  host.
- **worktree**: the sandbox works in its own worktree (`~/.local/share/agent-sandbox/worktrees/...`) on branch
  `asb/<name>`, which you can see and review on the host at once. The agent can commit, amend, rebase and reset there,
  and create `asb/*` branches. It cannot move other branches, create tags, stash, change the repository config or
  hooks, or touch packed history. Not supported for reftable repositories.

`--git MODE` picks the mode for one run without editing the config. It requires `-n NAME`; a worktree it creates stays
(remove it with `worktree rm`), and later runs of that name need `--git worktree` again.

In both modes these are read-only inside the sandbox when they exist: `.agent-sandbox/`, `.git`, `.envrc`,
`.claude/settings.json`, `.claude/settings.local.json`, `.claude/hooks`, `.mcp.json`, `.opencode`, `.codex`,
`.pi`, `.vscode`, `.idea`, `.husky`, `.pre-commit-config.yaml`, `lefthook.yml`, `mise.toml`, `.nvim.lua`, `.exrc`,
the directory `core.hooksPath` points to, git config files pulled in with `include.path`/`includeIf` (created empty
if missing), and `readonly` from the config. A symlinked entry, or one under a symlinked directory, stops the sandbox
from starting. A `core.hooksPath` or include that reaches the project through a symlink (for example under a symlinked
`$HOME`) is protected too; one with a `..` below the project root (other than right after `.git`) stops the sandbox
from starting, since the agent could redirect it. In worktree mode, a symlink in the worktree's git admin files (its `.git` file,
`.git/worktrees/<name>/` and the `commondir`, `gitdir` and `config.worktree` files in it) also stops the sandbox from
starting.

## After each session

agent-sandbox scans the project for nested `.git` directories (their config and hooks would run when you `cd` there)
and for protected files the agent created, prints a warning, and records the findings in
`~/.local/share/agent-sandbox/state/<project>/findings`. Inspect or delete the paths; delete the findings file once
reviewed (with `allow_case_insensitive_fs`, this also accepts the current protected-file state as the next baseline).
With `--strict` or `strict = true`, agent-sandbox refuses to start while findings remain.

## Cleaning up

Sandboxes stop themselves when idle, but their volumes, images and state stay until you remove them:

```sh
agent-sandbox prune all --dry-run          # what this project would lose
agent-sandbox prune all --force            # everything of this project, stopping its running sandboxes
agent-sandbox prune all --orphaned         # everything of projects whose directory is gone
agent-sandbox prune images --all-projects --base   # every image, including the shared base images
```

| Kind | What |
|---|---|
| `containers` | sandbox containers; running ones only with `--force`, which ends their sessions |
| `volumes` | the home volume (agent settings, sessions and history) and cache volumes; kept while a sandbox of the project exists |
| `images` | project images; base images, shared by all projects, only with `--base` |
| `state` | the trust approval (you are asked again) and the post-session scan findings |
| `all` | all of the above |

`prune` lists what it will remove and asks first; without a terminal it needs `--yes`. It never removes anything a
container still uses, anything without agent-sandbox's labels, or worktrees (use `worktree rm`). `--orphaned` judges a
project by whether its directory exists, so a project on an unmounted drive counts as deleted; check the list.
Volumes created by agent-sandbox versions before `prune` do not record their project's directory: `--orphaned`
names their project IDs and keeps them, and `--all-projects` removes them.

## Residual risks

agent-sandbox narrows what an agent can do; it does not make running one risk-free.

- Kernel and podman escapes are out of scope. The layers are rootless podman, user namespaces, seccomp and SELinux.
- macOS with `allow_case_insensitive_fs = true`: on a case-insensitive volume, a protected file can be modified through
  a differently cased name. This is detected after the session, not prevented.
- The agent can read the tokens in `secrets.env`. In `open` and `restricted` mode it can send them anywhere. They are
  shared by all projects, so a leaked token is a leak for all of them.
- `allowlist` reduces exfiltration but does not stop it: the agent can send data through an allowed API, for example
  with an attacker's API key.
- `open` mode can reach the host through `host.containers.internal`, and the LAN.
- `restricted` and `allowlist` block the host's own addresses as they were when the sandbox started. An address the
  host gains later (a VPN coming up, another network) stays reachable until the sandbox restarts (`stop`).
- Protected paths that did not exist when the sandbox started are not protected; the post-session scan only detects
  them.
- An approved project Containerfile runs its `RUN` steps on the host with podman's unrestricted build network. Review
  it like any script you run.
- The agent can change any project file, including build scripts, `Makefile`, `package.json` scripts and tests that
  you later run on the host. Review diffs before running project code on the host.
- Worktree mode: the agent can overwrite or delete loose objects the host has not packed yet. `--gc` packs them first;
  it refuses to run while any sandbox of the project is running (stop them first), or if any worktree's git admin
  dir (`.git/worktrees/`) contains a symlink.
- Named sandboxes of one project share its home and cache volumes, so state one session plants persists into later
  sessions of the same project (never of another project).
- In `ro` mode, named sandboxes of one project share the project directory. While one runs, its agent can race the
  symlink checks of another sandbox of the same project as it starts (`-n NAME`), for example by swapping a protected
  file for a symlink between the check and `podman run`, which would mount the symlink's target. Stop the other
  sandboxes of the project before starting a new one if this matters to you.
- A session can leave a background process running, which keeps the sandbox from going idle; `stop` ends it.
