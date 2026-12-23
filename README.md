# agent-sandbox

Run AI coding agents (`claude`, `opencode`, `pi`, ...) in permissive mode inside a per-project sandbox that can see
only the project. On Linux the sandbox is a rootless podman container; on macOS it is an Apple `container` container,
one lightweight VM per sandbox.

The agent may do anything inside the project. Outside it, it should be able to do as little as possible: no host
secrets (`~/.ssh`, cloud credentials, other repos), no way to plant files the host later runs, no access to the host or
LAN by default, and optionally no exfiltration. The design and its reasoning are in
[docs/specs/2026-11-12-agent-sandbox-design.md](docs/specs/2026-11-12-agent-sandbox-design.md).

## Requirements

- Linux with rootless podman 5.0 or newer (developed on Fedora with podman 6, SELinux enforcing)
- the `nf_tables` kernel module (`sudo modprobe nf_tables` if `_init` cannot apply its rules)
- or macOS 26 or newer on Apple silicon, with Apple `container` 1.8.0 or newer (`brew install container`) and its
  service running (`container system start`; agent-sandbox never starts it for you)
- Go 1.27 to build

## Install

## From Release

Tagged [releases](https://github.com/kubermatic-labs/agent-sandbox/releases) also publish a darwin/arm64 archive whose
binary already embeds the guest binary, with a checksum file and a keyless Sigstore bundle signed by the release
workflow (the release-artifact workflow is documented in spec section 12.9). Once a release exists, it can be installed
instead of building:

```sh
VERSION=X.Y.Z  # a published release tag, without the leading v
ARCHIVE="agent-sandbox_${VERSION}_darwin_arm64.tar.gz"
BASE="https://github.com/kubermatic-labs/agent-sandbox/releases/download/v${VERSION}"
curl -fsSLO "${BASE}/${ARCHIVE}" -O "${BASE}/checksums.txt" -O "${BASE}/checksums.txt.sigstore.json"
# Optional, with cosign installed: verify the checksums file's Sigstore bundle
# signed by the release workflow before trusting it.
cosign verify-blob --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp "^https://github.com/kubermatic-labs/agent-sandbox/.github/workflows/release.yml@refs/tags/v" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com checksums.txt
# check only this archive; shasum -c fails if checksums.txt does not list it
grep " ${ARCHIVE}\$" checksums.txt | shasum -a 256 -c - &&
  tar -xzf "${ARCHIVE}" agent-sandbox &&
  install -m 0755 agent-sandbox /usr/local/bin/  # or another directory on $PATH
```

The release binary is not notarized. `curl` does not quarantine the download, but an archive downloaded with a browser
is, and Gatekeeper then refuses to run the binary: remove the flag with `xattr -d com.apple.quarantine agent-sandbox`.

### Build From Source

```sh
CGO_ENABLED=0 go install k8c.io/agent-sandbox/cmd/agent-sandbox@main
```

`CGO_ENABLED=0` is required: the binary runs inside the sandbox as its init and must be static. Plain `go install`
enables cgo whenever a C compiler is installed, and agent-sandbox refuses to start a sandbox from such a build.

On macOS, `go install` builds a binary without the embedded Linux guest binary, so it cannot start a sandbox. Clone
the repository and run `make install` (or `make build` and copy `dist/agent-sandbox`): on Apple silicon it first
builds the linux/arm64 guest binary and embeds it in the darwin binary, so there is one file to install.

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

Agents can authenticate through a keychain profile (see [Credential profiles](#credential-profiles)) or
`~/.config/agent-sandbox/secrets.env` (see [Secrets](#secrets)):

```sh
claude setup-token               # on the host, once
agent-sandbox login claude       # paste the token; stored in the keychain
agent-sandbox --profile claude -- claude
```

## macOS (Apple container)

Requirements: macOS 26 or newer, Apple silicon (Intel Macs are not supported), Apple `container` 1.8.0 or newer.
Install it with `brew install container`, then start its service:

```sh
container system start
agent-sandbox status --all        # in a project; prints the "container system start" hint if the service is stopped
```

The runtime depends on the OS: podman on Linux, Apple `container` on macOS. There is no podman path on macOS.

Differences on macOS:

- **One VM per sandbox.** No shared VM mounts all of `$HOME`, as podman machine would.
- **Confinement by agent-sandbox.** Apple `container` has no seccomp filter, user namespace or `no-new-privileges`, so
  agent-sandbox applies podman's default seccomp profile and `no_new_privs` itself. Sessions run as your uid with no
  capabilities.
- **Single-file mounts.** A read-only file from outside the project is copied when the sandbox starts, so later host
  edits need a restart. A read-write file works only if its folder could be mounted read-write too, because the whole
  folder is shared with the VM (sessions see only the file). `~/todo.txt` is refused; move it to a folder of its own,
  such as `~/notes/todo.txt`.
- **One network per sandbox.** Sandboxes cannot reach each other. The Mac is the gateway (`x.y.z.1`) and the only DNS
  server accepted in `restricted` and `allowlist` mode. At most 63 sandbox networks can exist; `stop` and `prune`
  free them.
- **Home and cache state in host directories**, under `~/.local/share/agent-sandbox/volumes/<project-id>/`, shared by
  all sandboxes of the project. Named volumes from earlier versions are migrated on first use, once no sandbox
  container of the project exists.
- **Process limit.** `resources.pids` becomes `--ulimit nproc`.
- **Container IDs** are names (`asb-<project-id>-<name>`), which `status` prints in full.
- **Case-insensitive APFS.** On the default macOS volume `.ENVRC` and `.envrc` are the same file, so a protected file
  could be changed under another spelling. agent-sandbox refuses to start when the project, the worktree, the main
  `.git` or a read-write `mounts` source is on such a volume. Either keep projects on a case-sensitive volume, each in
  a folder of its own and not at the volume's root:

  ```sh
  diskutil apfs addVolume <container-disk> "Case-sensitive APFS" Code
  ```

  or set `allow_case_insensitive_fs = true` in the global config. Changes to protected files are then reported after
  the session, not prevented.
- **Builder hangs.** If `container build` hangs (its logs repeat `reset healthcheck failure`), interrupt it, run
  `container builder delete` and retry.

Details: [macOS notes](docs/manual/09-macos.md) and
[spec 12](docs/specs/2026-11-12-agent-sandbox-design.md#12-apple-container-engine-macos).

## Secrets

Each project gets its own home state (a podman named volume on Linux; a host directory bind-mounted on macOS), so a
`claude login` or `opencode auth login` inside one sandbox does not carry over to another project, and host logins
(`~/.claude`, `~/.config/opencode`, ...) are never mounted. Instead, agent credentials live in one file,
`~/.config/agent-sandbox/secrets.env`, which is passed to every sandbox container when it starts:
`podman run --env-file` on Linux and `container run --env-file` on macOS.

```sh
# ~/.config/agent-sandbox/secrets.env, one KEY=value per line
# CLAUDE_CODE_OAUTH_TOKEN comes from `claude setup-token` on the host:
CLAUDE_CODE_OAUTH_TOKEN=sk-ant-oat01-...
ANTHROPIC_API_KEY=sk-ant-api03-...
OPENAI_API_KEY=sk-...
```

- The file is optional. If it exists it must be a regular file (not a symlink) with mode exactly `0600`; otherwise
  agent-sandbox refuses to start (a wrong mode prints the `chmod` to run). Its contents are read by the runtime's
  native `--env-file` support; agent-sandbox does not parse or rewrite the file.
- It is global only. A project's `.agent-sandbox/config.toml` cannot name another env file, and `env` there is for
  non-secret settings: it is part of the repository and shown in the trust prompt.
- It is read when the sandbox container starts. Editing it does not affect a running sandbox; run
  `agent-sandbox stop` (or `--replace`) to pick up new values. Creating or deleting the file changes the sandbox's
  config (the `--env-file` path is part of the run argv and policy hash), so new sessions are refused until it is
  restarted (or `--replace`).
- Values are visible on the host to anyone who can run `podman inspect` as your user (Linux) or `container inspect` as
  your user (macOS). The agent can also read them inside the sandbox.
- Put only what the agents need there. Everything in it is readable by the agent (see
  [Residual risks](#residual-risks)); use narrowly scoped tokens you can revoke, not personal long-lived keys. For
  other credentials a project needs (a kubeconfig, a registry token), prefer a read-only entry in `mounts` scoped to
  that project.

## Credential profiles

A credential profile is a named set of `KEY=VALUE` variables stored in the host keychain: the macOS login keychain,
or the Secret Service `login` collection on Linux (gnome-keyring, KWallet; a D-Bus session is required). A session
started with `--profile NAME`, or with `profile = "NAME"` in the config, gets those variables. Setting up a profile is
optional; `secrets.env` keeps working, and a profile's values win over it.

```sh
agent-sandbox login claude              # preset: CLAUDE_CODE_OAUTH_TOKEN (from `claude setup-token`) or ANTHROPIC_API_KEY
agent-sandbox login opencode            # preset: OPENCODE_API_KEY, ANTHROPIC_API_KEY, OPENAI_API_KEY
agent-sandbox login work --preset claude   # a second profile with the claude prompts
agent-sandbox login ci -y < vars.env    # no terminal: KEY=VALUE lines from stdin; -y replaces an existing one
agent-sandbox profiles                  # profile names and variable names, never values
agent-sandbox logout work
agent-sandbox --profile claude -- claude
```

- When stdin is a terminal, `login` prompts for each preset variable (Enter skips it) and then for any other
  variables; values are read without echo, and with stderr redirected the prompts go to the terminal (`/dev/tty`). A profile needs at least one variable. Logging in to an existing profile asks before
  replacing it; without a terminal it refuses unless `--yes` is given. Ctrl-C, Ctrl-\ or Ctrl-Z during hidden input
  abort the login (nothing is saved) and restore the terminal. When stdin is not a terminal it reads `KEY=VALUE` lines (blank lines and `#` comments are skipped).
- Profile keys follow the config `env` rules: valid names, none of the variables the wrapper sets itself (see
  [Configuration](#configuration)). A profile holds at most about 2 KB (the macOS keychain's limit).
- A profile is read from the keychain every time a session starts and given only to that session: its values go
  into the environment of the `podman exec` / `container exec` process, and the exec command line names only the keys
  (`--env KEY`). agent-sandbox never writes values to a file or a command line, and they are not part of the sandbox
  container's configuration (not in `podman inspect` / `container inspect`); the sandbox's init and allowlist proxy
  never see them.
- So a profile is not part of the sandbox's config: editing a profile or switching `--profile` takes effect in the
  next session without `stop` or `--replace`, and sessions of one sandbox can use different profiles.
- `--profile NAME` overrides the config's `profile`; `--profile=""` runs a session without one. `profile` may be set in
  the global or the project config (a project config is shown in the trust prompt).
- Session variable order: `secrets.env` (container environment), then config `env`, then the profile, then the
  wrapper's own variables; later ones win.
- The agent can read the values of the profile its session uses (see [Residual risks](#residual-risks)).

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
enforces an older policy. Ctrl-C/SIGTERM during startup (before the sandbox is ready) cancels the wait, removes a
container this invocation started and its staged files, and exits 1; a second signal terminates even a command that
ignores cancellation. Once the session has started, SIGINT/SIGTERM belong to it: the wrapper is not stopped by them and
always runs the post-session scan when the session ends; a signal then only aborts a restart of the sandbox (the idle
race), and the scan's engine call and state-lock wait are bounded.

| Command | |
|---|---|
| `agent-sandbox [-n NAME [--git MODE]] [--profile PROFILE] [--strict] [--gc] [--replace] [-- CMD ARGS...]` | run a session; the exit code is the command's; `--replace` replaces a running sandbox whose config, git mode, image or binary is out of date; `--git ro\|worktree` overrides `git` for this run (requires `-n`, never replaces a sandbox running in another mode); `--profile` gives this session a credential profile's variables, overriding `profile` (`--profile=""` for none) |
| `agent-sandbox init [--base IMAGE] [--caches LIST]` | create `.agent-sandbox/{config.toml,Containerfile}` and trust them; `--base` sets `base` in `config.toml`; `--caches go,npm` sets `caches` (default: detected from `go.mod`/`go.work`, `package.json`, `requirements.txt`/`pyproject.toml`/`setup.py`/`setup.cfg`/`Pipfile` at the project root; `--caches=` for none) |
| `agent-sandbox trust` | review `.agent-sandbox/` against the last approved version and approve it |
| `agent-sandbox build [--no-cache] [--pull]` | rebuild images; `--pull` refreshes image and the agents |
| `agent-sandbox status [--all]` | this project's sandboxes (`--all`: every project's, plus volumes) |
| `agent-sandbox stop [-n NAME \| --all]` | stop a sandbox of this project now (`--all`: all of this project's) |
| `agent-sandbox worktree list` | worktree-mode worktrees: branch, commits ahead, dirty, running, path |
| `agent-sandbox worktree rm NAME [--force] [--delete-branch]` | remove a worktree (the branch stays by default) |
| `agent-sandbox login [PROFILE] [--preset claude\|opencode] [-y]` | store a credential profile in the keychain; see [Credential profiles](#credential-profiles) |
| `agent-sandbox logout PROFILE` | remove a credential profile |
| `agent-sandbox profiles` | list credential profiles and their variable names |
| `agent-sandbox prune KIND... [--orphaned \| --all-projects] [--base] [--force] [--dry-run] [-y]` | remove this project's `containers`, `volumes`, `images`, `state` or `all`; see [Cleaning up](#cleaning-up) |

Inside the sandbox the project is at the same path as on the host, the working directory follows yours, and `$HOME`
is the project's own home state (a podman named volume on Linux, a host directory bind-mounted on macOS). `$HOME`
keeps its raw host spelling even when it is a symlink, so the home volume is mounted at the guest path sessions use;
when `$HOME` is a symlink and the project lies under the resolved real home, the project still mounts at its real
host path, so it is not lexically nested under that raw guest `$HOME` path. The resolved canonical path is used only
for host-side protected-path and overlap checks.

`stop --all` tries every sandbox of the project even when one stop or cleanup fails, prints `stopped NAME` for each
success, and returns the joined errors.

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
profile       = "claude"            # keychain credential profile for sessions (see Credential profiles)
mounts        = []                  # [{ src = "~/.kube/kind.yaml", dst = "~/.kube/config", ro = true }]
caches        = ["go"]              # go | npm | pip: per-project cache volumes (host dirs on macOS)
resources     = { memory = "8g", cpus = 4, pids = 4096 }
strict        = false               # refuse to start while scan findings are unresolved
# git_user_name  = "Jane Doe"       # worktree mode commit identity, default "agent-sandbox (<name>)"
# git_user_email = "jane@example.com" # default "agent-sandbox@localhost"
```

Every key is explained in the [configuration manual](docs/manual/04-configuration.md); the exact rules are in
[spec 3.1](docs/specs/2026-11-12-agent-sandbox-design.md#31-config-files).

**`env`** is for non-secret settings. Variables the wrapper sets itself are refused: `HOME`, `PATH`, `USER`, the proxy
variables (`HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY` and their lowercase forms), `GIT_CONFIG*`, `GOMODCACHE`, `GOCACHE`,
`npm_config_cache` and `PIP_CACHE_DIR`.

**`resources.cpus`** must be a whole number on macOS.

**`mounts`** refuses sources that would undo the sandbox:

- `/` and `$HOME`;
- anything inside or containing a system directory, `$XDG_RUNTIME_DIR`, `~/.ssh`, `~/.gnupg`, `~/.config`, podman's
  storage or agent-sandbox's data dir;
- the project, its parents and anything inside it;
- read-write only: dotfiles and anything inside a dot-directory under `$HOME`, and `$PATH` directories;
- macOS: `~/Library`, `$TMPDIR`, `/Volumes` itself (directories on a volume are fine), `/System`, `/.vol` and
  `.agent-sandbox-worktrees`.

Mount paths and the project root cannot contain `:` or `,` (on macOS also `=`). Destinations cannot cover the project
or the paths agent-sandbox uses in the sandbox, such as `/cache` and `/run/asb`.

**`allow_case_insensitive_fs = true`** (macOS, global config only, off by default) allows projects on a
case-insensitive volume, where writing `.ENVRC` changes the protected `.envrc`. Such changes are then reported after
the session, not prevented. See [macOS notes](docs/manual/09-macos.md#case-insensitive-apfs).

Optional files in `~/.config/agent-sandbox/`:

- `home/` is copied once into each new project home, for example a `.gitconfig` or agent settings.
- `base/<distro>/Containerfile` (`fedora`, `debian`, `ubuntu` or `alpine`) replaces that built-in base image.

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
`run 'agent-sandbox trust'`. Only the approved copy is used, never the live directory. Symlinks are not allowed in it.

## Network modes

- **restricted** (default): the internet is reachable; the host, the LAN, link-local and private ranges, and the
  host's on-link subnets (including global IPv6 /64s), and every address the host has on any interface, with its
  subnet, are rejected. DNS goes only through pasta's forwarder on Linux, or only through the sandbox network's
  gateway (`x.y.z.1`) on macOS. `allow_cidrs` opens exceptions. Blocked connections fail at once with "No route to
  host".
- **allowlist**: sessions reach nothing but a proxy on `127.0.0.1:3128` (set as `HTTPS_PROXY`), which allows the
  agents' API and login endpoints plus `allow_domains` (`example.com`, or `*.example.com` for subdomains). There is no
  TLS interception. Tools that ignore the proxy fail. Denied hosts show in the container's logs (`podman logs
  <container>` on Linux, `container logs <container>` on macOS).
- **open**: no filtering.

Rules are applied with nftables inside the container's network namespace before any session starts; the session user
has no capabilities and cannot change them. On macOS each sandbox also has its own network, so sandboxes cannot reach
each other.

## Git modes

- **ro** (default): the project is writable, `.git` is read-only. The agent edits files; you stage and commit on the
  host.
- **worktree**: the agent works in its own worktree on branch `asb/<name>`, which you can review on the host at once.
  It can commit, amend, rebase, reset and create `asb/*` branches. It cannot move other branches, tag, stash, change
  the repository config or hooks, or touch packed history. Reftable repositories are not supported.

Worktrees are kept in `~/.local/share/agent-sandbox/worktrees/` (on macOS sometimes in `.agent-sandbox-worktrees` at
the root of the project's volume, see [macOS notes](docs/manual/09-macos.md#case-insensitive-apfs)) until you remove
them with `worktree rm`.

`--git MODE` sets the mode for one run and requires `-n NAME`. Later runs of that name need `--git worktree` again.

### Protected files

In both modes these are read-only in the sandbox if they exist when it starts:

- `.agent-sandbox/`, `.envrc`, `.mcp.json`, `.claude/settings.json`, `.claude/settings.local.json`, `.claude/hooks`,
  `.opencode`, `.codex`, `.pi`, `.vscode`, `.idea`, `.husky`, `.pre-commit-config.yaml`, `lefthook.yml`,
  `.lefthook.yml`, `mise.toml`, `.mise.toml`, `.nvim.lua`, `.exrc`;
- `.git` (in worktree mode, with the few writable parts the agent needs to commit);
- the directory `core.hooksPath` points to, and git config files included from inside the project (both are created
  empty if missing);
- the paths in `readonly`.

The sandbox does not start if a protected path, or a parent of it, is a symlink, if `core.hooksPath` or an include has
an unsafe `..` inside the project, or if a worktree's git admin files are symlinks. On macOS, `_init` also locks the
parent directories of protected files and checks that every read-only path is in place before any session starts.

Details: [manual](docs/manual/06-git-and-protected-files.md), spec
[5](docs/specs/2026-11-12-agent-sandbox-design.md#5-git-modes) and
[12.3](docs/specs/2026-11-12-agent-sandbox-design.md#123-run-lowering).

## After each session

agent-sandbox scans the project for nested `.git` directories (their config and hooks would run when you `cd` there),
for protected files the agent created, and for deny-list paths hidden behind a symlinked parent (reported without
following or hashing the target), prints a warning, and records the findings in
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
| `containers` | sandbox containers; running ones only with `--force`, which ends their sessions. Leftover one-shot volume helper (init/migration) containers are removed even without `--force`. Staged file copies under `<data>/staged/<container>` whose container no longer exists are removed too (only entries named like a container; a symlink at that exact path is unlinked itself, never followed) |
| `volumes` | the home state (agent settings, sessions and history) and cache volumes: podman named volumes on Linux, per-project host directories under `~/.local/share/agent-sandbox/volumes/` on macOS; kept while a sandbox of the project exists |
| `images` | project images; base images, shared by all projects, only with `--base`; empty/`<none>`/`repo:<none>` image tags and container references are placeholders and never match another image's container count |
| `state` | the trust approval (you are asked again), post-session scan findings and protected-file baselines |
| `all` | all of the above |

`prune` lists what it will remove and asks first; without a terminal it needs `--yes`. It never removes:

- anything a container still uses;
- anything without agent-sandbox's labels, or unknown directories in its volume store (macOS);
- worktrees (use `worktree rm`).

`--orphaned` selects projects whose directory no longer exists. A project on an unmounted drive counts as deleted, so
check the list. Volumes from versions before `prune` do not record their project: `--orphaned` lists and keeps them,
`--all-projects` removes them. Details: [spec 2.5](docs/specs/2026-11-12-agent-sandbox-design.md#25-prune).

## Residual risks

agent-sandbox narrows what an agent can do; it does not make running one risk-free. Kernel and runtime escapes are out
of scope.

**Secrets and network**

- The agent can read every token it gets, and in `open` and `restricted` mode send it anywhere. `secrets.env` is
  shared by all projects, so one leak affects all of them.
- `secrets.env` values are visible to your user in `podman inspect` / `container inspect`. Profile values are not, but
  while a session runs, your user, root and other sessions of the same sandbox can read them from its process
  environment. On Linux, podman may also keep them in its own state under `~/.local/share/containers` during the session.
- Any process of your user can read the keychain items without a prompt.
- `allowlist` reduces exfiltration but does not stop it: the agent can send data through an allowed API, for example
  with an attacker's API key.
- `open` mode can reach the host and the LAN.
- `restricted` and `allowlist` block the addresses the host had when the sandbox started. One gained later, such as a
  VPN, stays reachable until the sandbox restarts.

**Project files**

- The agent can change any project file you may later run on the host: build scripts, `Makefile`, `package.json`
  scripts, tests. Review diffs first.
- Protected paths that did not exist when the sandbox started are not protected; the post-session scan only detects
  them.
- `RUN` steps of an approved project Containerfile run on the host (on macOS in Apple's builder VM) with unrestricted
  network access. Review them like any script.
- Worktree mode: the agent can overwrite or delete git objects the host has not packed yet. `--gc` packs them first;
  it needs all sandboxes of the project stopped.

**Several sandboxes or sessions of one project**

- They share home and cache state, so what one session plants persists into later ones (never into other projects).
- In `ro` mode, a running agent can race the symlink checks of another sandbox that is starting, and expose a
  symlink's target to it. Stop the project's other sandboxes first if this matters to you.
- A background process left by a session keeps the sandbox from going idle; `stop` ends it.

**macOS**

- A read-write single-file mount shares the file's whole folder with the VM, though not with its sessions.
- Mount sources and targets are checked right before the container starts, but Apple's CLI opens them again
  afterwards. A host process, or another session of the project, that swaps a path in that window can redirect a mount.
- Another session of the project can rename a parent of a protected file while a sandbox starts, before `_init` locks
  it. `_init` refuses to start if a protected path is then missing or writable.
- With `allow_case_insensitive_fs = true`, protected files can be changed through another spelling. This is detected
  after the session, not prevented.

Details: [spec 11](docs/specs/2026-11-12-agent-sandbox-design.md#11-residual-risks).
