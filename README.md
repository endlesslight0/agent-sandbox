# agent-sandbox

Run AI coding agents (`claude`, `opencode`, `pi`, ...) in permissive mode inside a per-project sandbox that can see
only the project. On Linux the sandbox is a rootless podman container; on macOS it is an Apple `container` container,
one lightweight VM per sandbox.

The agent may do anything inside the project. Outside it, it should be able to do as little as possible: no host
secrets (`~/.ssh`, cloud credentials, other repos), no way to plant files the host later runs, no access to the host or
LAN by default, and optionally no exfiltration. The design and its reasoning are in
[docs/specs/2026-11-12-agent-sandbox-design.md](docs/specs/2026-11-12-agent-sandbox-design.md).

## Quick start on macOS

```sh
brew install container
git clone https://github.com/kubermatic-labs/agent-sandbox.git && cd agent-sandbox
make install                                       # embeds the Linux guest binary; installs to $(go env GOPATH)/bin
agent-sandbox setup
cd ~/src/myproject && agent-sandbox
```

`setup` guides the first run: it checks and (if you agree) starts Apple `container`, explains the case-insensitive
APFS trade-off and offers to create a case-sensitive volume, use an existing one, allow the disk, or skip, captures a
Claude subscription token without displaying it, imports an OpenCode Go key if you say yes (or takes a hidden paste),
writes a default agent and `network = "allowlist"`, builds the base image, and verifies the keys with one tiny request
each. It never prints a secret and never edits your shell rc files. A new case-sensitive APFS volume shares free space
with the main disk and appears as a separate volume to Spotlight and Time Machine (Time Machine includes it by
default). A bad volume name or failed command returns to the volume menu and prints the exact command for you to run
in Terminal; setup re-checks when you say so and never runs sudo. Re-run setup any time; it shows the current state and
asks keep/replace.

`agent-sandbox doctor` is the read-only companion: it checks the runtime, global config, `secrets.env`,
case-sensitive APFS volumes under `/Volumes`, base image, home seed and the current project, and prints a one-line fix
for each problem. It makes no network calls and writes nothing; warnings exit 0, failures exit 1.

## Requirements

- Linux with rootless podman 5.0 or newer (developed on Fedora with podman 6, SELinux enforcing)
- the `nf_tables` kernel module (`sudo modprobe nf_tables` if `_init` cannot apply its rules)
- or macOS 26 or newer on Apple silicon, with Apple `container` 1.7.0 or newer (`brew install container`) and its
  service running (`container system start`; `setup` offers to start it, other commands never do)
- Go 1.27 to build

## Install

For now it's "install from main it's always safe and stable".

```sh
CGO_ENABLED=0 go install k8c.io/agent-sandbox/cmd/agent-sandbox@main
```

`CGO_ENABLED=0` is required: the binary runs inside the sandbox as its init and must be static. Plain `go install`
enables cgo whenever a C compiler is installed, and agent-sandbox refuses to start a sandbox from such a build.

On macOS, `go install` builds a binary without the embedded Linux guest binary, so it cannot start a sandbox. Clone
the repository and run `make install` (or `make build` and copy `dist/agent-sandbox`): on Apple silicon it first
builds the linux/arm64 guest binary and embeds it in the darwin binary, so there is one file to install.

Tagged [releases](https://github.com/kubermatic-labs/agent-sandbox/releases) also publish a darwin/arm64 archive whose
binary already embeds the guest binary. Once a release exists, it can be installed instead of building:

```sh
VERSION=X.Y.Z  # a published release tag, without the leading v
curl -fsSLO "https://github.com/kubermatic-labs/agent-sandbox/releases/download/v${VERSION}/agent-sandbox_${VERSION}_darwin_arm64.tar.gz"
tar -xzf "agent-sandbox_${VERSION}_darwin_arm64.tar.gz" agent-sandbox
install -m 0755 agent-sandbox /usr/local/bin/  # or another directory on $PATH
```

The release binary is not notarized. `curl` does not quarantine the download, but an archive downloaded with a browser
is, and Gatekeeper then refuses to run the binary: remove the flag with `xattr -d com.apple.quarantine agent-sandbox`.

## Development

```sh
make build          # will build a binary to dist/agent-sandbox (macOS: embeds the linux/arm64 guest binary)
make install        # will build a binary to $GOBIN/agent-sandbox (macOS: same)
make test           # unit tests
make integration    # real runtime: rootless podman on Linux, Apple container on macOS; each escape attempt must fail
make lint
```

The integration tests use `AGENT_SANDBOX_CONFIG_DIR` and `AGENT_SANDBOX_DATA_DIR` to keep their state out of yours;
they never change `XDG_*`, which would also move podman's own configuration and image store. On macOS, integration
projects live under `$HOME` (not `$TMPDIR`, which is also the runtime dir).

For the macOS/Apple container change, the Linux (podman) integration suite was not re-run on a Linux host. Linux
behaviour is covered by the frozen, byte-identical podman goldens and the Linux unit tests; run `make integration` on a
Linux box to repeat the escape tests there.

Agents can authenticate through `~/.config/agent-sandbox/secrets.env` (see [Secrets](#secrets)):

```sh
claude setup-token               # on the host, once
printf 'CLAUDE_CODE_OAUTH_TOKEN=%s\n' "<token>" > ~/.config/agent-sandbox/secrets.env
chmod 600 ~/.config/agent-sandbox/secrets.env
```

## macOS (Apple container)

Requirements: macOS 26 or newer, Apple silicon (Intel Macs are not supported), Apple `container` 1.7.0 or newer.
Install it with `brew install container`, then run `agent-sandbox setup`: it offers to start the service, guides the
agent keys, and can build the base image. To start the service by hand instead:

```sh
container system start
agent-sandbox status --all        # prints the "container system start" hint if the service is stopped
```

`agent-sandbox` picks the runtime by OS: podman on Linux, Apple `container` on macOS. There is no podman path on macOS.

Differences on macOS:

- **One VM per sandbox.** Apple `container` gives every container its own lightweight VM, so there is no shared VM
  that mounts all of `$HOME` (as podman machine would). Isolation between projects is therefore stronger than one
  shared Linux VM; inside one sandbox, the guest kernel is still shared by its sessions.
- **podman's seccomp profile, applied by agent-sandbox.** Apple `container` applies no seccomp filter and has no user
  namespace or `no-new-privileges`. `_init` installs podman's default seccomp profile (the same file, evaluated for the
  same capabilities as a Linux sandbox) on itself and the allowlist proxy, and every command goes through a small
  `_session` shim that sets `no_new_privs`, installs the same filter, verifies the uid, capability and seccomp state,
  and only then execs. Sessions run as your uid with no capabilities; `su` and setuid binaries cannot regain the
  sandbox's `NET_ADMIN`/`SYS_ADMIN`.
- **Directories only.** Apple `container` cannot mount a single file. Read-only files inside the project (`.envrc`,
  `.claude/settings.json`, ...) are bound read-only inside the guest by `_init`; a read-only `mounts` entry for a file
  is staged into a directory and bound the same way. A **read-write single-file** `mounts` entry works as on Linux
  (edits flow both ways), but its whole parent directory is shared with the VM while the sandbox runs: `_init` binds
  the file and detaches the directory before any session starts, so sessions cannot see the other files, though a
  guest kernel exploit could. Keep such files in a small directory of their own (for example `~/.config/tool/`, not
  `~`).
- **Same hostname as on Linux.** Apple `container` has no `--hostname`; `_init` sets `asb-<project directory>` before
  dropping privileges.
- **`nproc` instead of `--pids-limit`.** `resources.pids` becomes `--ulimit nproc=<pids>`. It counts processes per uid,
  but every sandbox is its own VM and all its sessions run as your uid, so it limits the sandbox as `--pids-limit` does.
- **One network per sandbox.** Each sandbox gets its own Apple `container` network, named after it, as pasta gives each
  Linux sandbox its own namespace: sandboxes cannot reach each other or Apple's builder VM, in any mode. The Mac is the
  network's gateway (`x.y.z.1`) and the only DNS server accepted in `restricted` and `allowlist` mode. `stop` and
  `prune` remove it. Apple allocates at most 63 such networks automatically; agent-sandbox refuses to create more (run
  `agent-sandbox prune`), because Apple's network helper hangs instead of failing.
- **Exit codes of stopped sandboxes.** Apple `container` does not report them; `_init` logs its exit code last, so a
  sandbox that failed is reported with its logs on the next run, as on Linux. One killed from outside is reported as
  stopped without an exit code.
- **No `top`.** `status` counts sessions by running `agent-sandbox _sessions` in the guest.
- **Case-insensitive APFS.** The default macOS volume treats `.ENVRC` and `.envrc` as the same file, so a differently
  cased write can modify a read-only-protected file on the host. agent-sandbox refuses to start when the project, the
  worktree, the main `.git` or a read-write `mounts` source is on such a volume. Either keep projects on a case-sensitive volume:

  ```sh
  diskutil apfs addVolume <container-disk> "Case-sensitive APFS" Code
  # move the projects there, or create them there, then use that path
  ```

  or set `allow_case_insensitive_fs = true` in `~/.config/agent-sandbox/config.toml` (global only; a project config
  setting it is an error) to accept detection instead of prevention: protected files are hashed before each session,
  changes are reported afterwards, and the post-session scan matches the deny-list case-insensitively. After reviewing
  a change, delete the findings file to accept the current state as the new baseline; `--strict` blocks until you do.
  This is a documented residual risk, not equivalent protection. `agent-sandbox setup` offers these choices (create a
  case-sensitive volume, use an existing one, allow the disk, or skip) and creates the volume only after showing the
  exact `diskutil apfs addVolume` command and asking. The new volume is a separate volume for Spotlight and Time
  Machine; Time Machine includes it by default.
- **Builder flake.** Apple `container`'s BuildKit builder can occasionally wedge (`container build` hangs, its logs
  repeat `reset healthcheck failure`). Interrupt it, run `container builder delete` and retry; a failed or
  interrupted build names this fix. agent-sandbox does not delete the builder itself, since that drops its cache.

`make integration` on macOS runs the Apple-container tests (first session and escape attempts, network modes, case
gate, lifecycle, worktrees, mounts); the podman integration suite is Linux-only.

## Secrets

Each project gets its own home volume, so a `claude login` or `opencode auth login` inside one sandbox does not carry
over to the next, and host logins (`~/.claude`, `~/.config/opencode`, ...) are never mounted. Instead, agent credentials
live in one file, `~/.config/agent-sandbox/secrets.env`, which is passed to every sandbox session as environment
variables:

```sh
# ~/.config/agent-sandbox/secrets.env, one KEY=value per line
CLAUDE_CODE_OAUTH_TOKEN=sk-ant-oat01-...    # from `claude setup-token`, or:
ANTHROPIC_API_KEY=sk-ant-api03-...
OPENAI_API_KEY=sk-...
OPENCODE_API_KEY=...
```

On macOS, `agent-sandbox setup` writes the keys through the selected backend: it runs `claude setup-token` and
captures the token without displaying it (a hidden paste is the fallback), imports the OpenCode Go key from your
OpenCode login only after an explicit yes (metadata is read first; unknown formats fall back to a hidden paste),
and never puts a value in argv, logs or error messages. With `secrets_store = "keychain"` the items live in the
login Keychain instead of this file.

- The file is optional. If it exists it must be a regular file with mode exactly `0600`; otherwise agent-sandbox
  refuses to start and prints the `chmod` to run. Names must match `[A-Za-z_][A-Za-z0-9_]*`; values keep spaces and
  `=` exactly as written.
- It is global only. A project's `.agent-sandbox/config.toml` cannot name another env file, and `env` there is for
  non-secret settings: it is part of the repository and shown in the trust prompt.
- On Linux it is read when the sandbox container starts (`podman run --env-file`); editing it does not affect a
  running sandbox, so run `agent-sandbox stop` (or `--replace`) to pick up new values. On macOS each
  `container exec` session receives the values in its own process environment, with only the key names in argv;
  PID 1 and the allowlist proxy never receive them and no secrets file is created. Editing the file takes effect on
  the next session without restarting; creating or deleting it likewise affects the next session.
- On Linux, values are visible on the host to anyone who can run `podman inspect` as your user. On macOS the
  values are only in the exec process environment and are not written to disk by agent-sandbox.
- On macOS, `setup` can store the keys in the login Keychain (`secrets_store = "keychain"`). The Keychain protects
  them at rest only: any process running as your user can read them through `security` without a prompt, and the
  agent in the sandbox can still read the tokens. The file is not used in that mode. With
  `keychain_prompt = true`, setup creates the items with no trusted applications, so every read asks for Allow
  (Always Allow adds `/usr/bin/security` to the item's ACL and makes later reads silent). `dump-keychain` without
  `-d` does not show the ACL, so doctor cannot detect an item that still trusts `/usr/bin/security`; re-run setup
  after enabling `keychain_prompt` to recreate the items.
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
| `agent-sandbox doctor` | macOS: read-only checks of the runtime, config, secrets, case-sensitive volumes, base image, home seed and current project; prints a fix for each problem (warnings exit 0, failures exit 1, Linux exits 2) |
| `agent-sandbox setup` | macOS: guided first-time setup (runtime, case sensitivity, Claude/OpenCode keys, home seed, default agent, network, base image, key verification); safe to re-run |

Inside the sandbox the project is at the same path as on the host, the working directory follows yours, and `$HOME`
is the project's own home volume.

## Configuration

Global: `~/.config/agent-sandbox/config.toml` (always trusted). Project: `<root>/.agent-sandbox/config.toml`. Project
values override global ones; lists are concatenated. Unknown keys are errors.

```toml
base          = "fedora:45"         # fedora:45 (default) | debian:12 | ubuntu:26.04 | alpine:3
secrets_store = "file"              # file (default) | keychain (macOS; global only)
keychain_prompt = false             # keychain: ask on every read (global only)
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

`allow_case_insensitive_fs = true` is **global only** (`~/.config/agent-sandbox/config.toml`) and off by default. On macOS,
where the default APFS volume is case-insensitive, agent-sandbox refuses to start when the project or a read-write `mounts`
source lies on such a volume, unless this opt-in is set: otherwise writing `.ENVRC` would modify the read-only-protected `.envrc`
on the host. With the opt-in, protected files are hashed before each session and changes are reported afterwards; the
post-session scan also matches the deny-list case-insensitively. A project config setting this key is an error.

`mounts` refuses anything that would undo the sandbox: `/`, `$HOME`, system dirs, `$XDG_RUNTIME_DIR` (the podman
socket), `~/.ssh`, `~/.gnupg`, `~/.config`, podman's storage, parents of the project, and read-write mounts of
dotfiles or `$PATH` directories. On macOS it also refuses `~/Library`, `~/.config/container`, `$TMPDIR` and `/Volumes`
itself (Keychains, cookies, Apple container's volume images).

`~/.config/agent-sandbox/home/`, if it exists, is copied into each new home volume (agent settings, a
`.claude.json` with onboarding done, a `.gitconfig`). `agent-sandbox setup` writes the Claude onboarding/theme keys
and, unless you decline permissive mode, `permissions.defaultMode = "bypassPermissions"` in `.claude/settings.json`
and OpenCode's permissive `permissions` rules in `.config/opencode/opencode.json`; a later run that declines
permissive mode resets those values. It seeds no project trust: the first interactive `claude` in a project asks
once, and `claude -p` never asks. `~/.config/agent-sandbox/base/<distro>/Containerfile`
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
`run 'agent-sandbox trust'`. The project image is built and `config.toml` is read from the approved copy, never
from the live directory. Symlinks are not allowed in `.agent-sandbox/`.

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
if missing), and `readonly` from the config. A symlinked entry stops the sandbox from starting.

## After each session

agent-sandbox scans the project for nested `.git` directories (their config and hooks would run when you `cd` there)
and for protected files the agent created, prints a warning, and records the findings in
`~/.local/share/agent-sandbox/state/<project>/findings`. Inspect or delete the paths; delete the findings file once
reviewed. With `--strict` or `strict = true`, agent-sandbox refuses to start while findings remain.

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

- Kernel and podman escapes are out of scope. The layers are rootless podman, user namespaces, seccomp and SELinux on
  Linux; Apple `container`'s per-sandbox VM, podman's seccomp profile and the `_session` no-new-privileges shim on
  macOS (there is no user namespace there).
- macOS read-write single-file `mounts`: the file's whole directory is shared with the sandbox's VM (not with its
  sessions) while it runs.
- macOS with `allow_case_insensitive_fs = true`: on a case-insensitive volume, a protected file can be modified through
  a differently cased name. This is detected after the session, not prevented.
- The agent can read the tokens in `secrets.env` (or the Keychain items). In `open` and `restricted` mode it can send
  them anywhere. They are shared by all projects, so a leaked token is a leak for all of them. On macOS the values
  are passed in the exec process environment, which any process running as your user could read; the agent can still
  read the tokens. The Keychain protects the items at rest only; `security` can read them without a prompt for any
  process running as your user.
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
- Worktree mode: the agent can overwrite or delete loose objects the host has not packed yet. `--gc` packs them first.
- Named sandboxes of one project share its home and cache volumes, so state one session plants persists into later
  sessions of the same project (never of another project).
- A session can leave a background process running, which keeps the sandbox from going idle; `stop` ends it.
