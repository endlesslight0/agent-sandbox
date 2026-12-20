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
- or macOS 26 or newer on Apple silicon, with Apple `container` 1.7.0 or newer (`brew install container`) and its
  service running (`container system start`; agent-sandbox never starts it for you)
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
builds the linux/arm64 guest binary and embeds it in the darwin binary, so there is one file to install. There the
cgo check applies to the embedded guest binary, the one that runs in the sandbox.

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

Agents can authenticate through `~/.config/agent-sandbox/secrets.env` (see [Secrets](#secrets)):

```sh
claude setup-token               # on the host, once
printf 'CLAUDE_CODE_OAUTH_TOKEN=%s\n' "<token>" > ~/.config/agent-sandbox/secrets.env
chmod 600 ~/.config/agent-sandbox/secrets.env
```

## macOS (Apple container)

Requirements: macOS 26 or newer, Apple silicon (Intel Macs are not supported), Apple `container` 1.7.0 or newer.
Your primary group must not be gid 0 (`wheel`): sessions run as your uid:gid and refuse gid 0, so a start with it fails.
Install it with `brew install container`, then start its service once:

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
  same capabilities as a Linux sandbox) on itself and the allowlist proxy, which also runs under `no_new_privs` (`_init`
  reads the proxy's state back from `/proc` before the sandbox is ready), and every command goes through a small
  `_session` shim that sets `no_new_privs`, installs the same filter, verifies the requested uid/gid (passed as
  `--uid`/`--gid`), capability and seccomp state, and only then execs. Sessions run as your uid with no capabilities;
  `su` and setuid binaries cannot regain the sandbox's `NET_ADMIN`/`SYS_ADMIN`.
- **Directories only.** Apple `container` cannot mount a single file. Read-only files inside the project (`.envrc`,
  `.claude/settings.json`, ...) are bound read-only inside the guest by `_init`; a read-only `mounts` entry for a file
  is staged into a directory and bound the same way. A **read-write single-file** `mounts` entry works as on Linux
  (edits flow both ways), but only if the file's folder could itself be mounted read-write: that whole folder is
  shared with the sandbox's VM while it runs (`_init` binds the file and detaches the folder before any session
  starts, so sessions see only the file). A folder that is `$HOME`, protected (`~/.ssh`, `~/.config`, `~/Library`,
  ...) or contains anything protected is refused, so `~/todo.txt` or `~/.gitconfig` cannot be mounted read-write;
  move such a file into a folder of its own (for example `~/notes/todo.txt`) and mount it from there.
- **Same hostname as on Linux.** Apple `container` has no `--hostname`; `_init` sets `asb-<project directory>` before
  dropping privileges.
- **`nproc` instead of `--pids-limit`.** `resources.pids` becomes `--ulimit nproc=<pids>`. It counts processes per uid,
  but every sandbox is its own VM and all its sessions run as your uid, so it limits the sandbox as `--pids-limit` does.
- **One network per sandbox.** Each sandbox gets its own Apple `container` network, named after it, as pasta gives each
  Linux sandbox its own namespace: sandboxes cannot reach each other or Apple's builder VM, in any mode. The Mac is the
  network's gateway (`x.y.z.1`) and the only DNS server accepted in `restricted` and `allowlist` mode. An existing
  same-named network without agent-sandbox's complete labels for this sandbox is refused, never adopted or deleted;
  incomplete expected labels are refused before any engine call. An erroring create that may have committed is
  probed with a non-cancelled short context: if the network carries this sandbox's complete labels it is reported
  as possibly created by this invocation and left in place, since labels alone do not prove ownership. Network
  creation and a failed start's cleanup are serialized under the sandbox lock (`<runtime>/<container>.lock`, the
  lock `Sandbox.ensure` takes): a network created for a failed start (including a refused reuse, a lowering error
  before any container exists, or a create whose outcome was ambiguous) is removed again only if this invocation
  created or may have created it, and only when no container of that project/sandbox remains; a lock or container
  listing failure keeps and logs it, a pre-existing network is never removed, and the cleanup is bounded by a short
  timeout even when the start was cancelled. `stop` and `prune` remove only
  networks carrying the complete expected labels (unknown-root or incomplete own-label ownership metadata is kept
  conservatively). Apple
  allocates at most 63 such networks automatically; agent-sandbox refuses to create more (run `agent-sandbox prune`),
  because Apple's network helper hangs instead of failing.
- **Shared per-project home/cache directories.** Apple `container` can attach a named volume to only one VM at a time,
  so on macOS the project's home and cache state lives in host directories under
  `~/.local/share/agent-sandbox/volumes/<project-id>/` and is bind-mounted read-write into every sandbox VM of that
  project. Concurrent named sandboxes and worktree sandboxes therefore work and share logins, history and caches
  (still never across projects). On Linux these remain podman named volumes. Existing named volumes from earlier
  versions are migrated automatically on first use (initialized volumes only; a failed or interrupted copy keeps the
  old volume intact and retries next start, and the old volume is removed once the new directory is complete;
  migration refuses while any sandbox container of the project still exists, running or stopped: a stopped one may
  still hold the old volume, which Apple refuses to delete, so the error names the sandboxes and how to remove
  them). On Linux, the home seed is copied only into
  a newly created named volume; an existing volume without its marker has the marker restored without following
  symlinks (a symlink or non-directory marker is unlinked; a marker directory tree is made owner-writable top-down
  and removed, including non-empty `0555`/`0000` and nested read-only directories, then the regular marker is
  written with `touch`) without copying the seed or recursively chowning existing files
  (the repair init mounts the volume without `:U`), and volumes initialized by earlier versions keep working.
  An initialized volume is skipped before any helper listing or one-shot init container runs; a leftover one-shot
  helper on it is removed by `prune containers`.
  `status --all` lists them by their logical volume names, and `prune volumes` removes the directories and project
  metadata when no sandbox remains. An
  existing unmarked project directory is adopted only when it is empty or contains solely our own regular
  `.project-*` metadata temp files (which are cleaned); any foreign content is refused untouched instead of
  adopted, unknown suffix directories under a
  valid project are never listed or removed, symlinks at exact expected volume/ready/staging paths are treated as
  incomplete and unlinked themselves without following or deleting their targets, a symlink/directory init marker
  (including a non-empty read-only directory) is replaced by a regular file, and cleanup repairs owner-writable
  modes and missing read/execute bits (including `0000`/`0100`/`0111`/`0444`/`0555` directories and the volume root)
  through a pinned no-follow chmod without following symlinks; every parent component is opened no-follow from `/`,
  so a symlinked ancestor is refused. Every host directory mount destination nested under
  another host-directory bind (the persistent home/cache volumes or any writable external mount, for example
  `~/tools/bin` under `$HOME` or an inner `/mnt/data/tools/bin` under an outer `/mnt/data`) is validated with
  no-follow against the deepest covering host directory before each start, so a session-planted symlink such as
  `~/tools -> /opt/agent-sandbox` refuses the start instead of redirecting a nested mount onto a reserved guest
  path. Old named volumes without the init marker are not copied.
- **Exit codes of stopped sandboxes.** Apple `container` does not report them; `_init` logs its exit code last, so a
  sandbox that failed is reported with its logs on the next run, as on Linux. Only a bounded tail of the log is read
  to find that last line, so a sandbox that floods its log (for example proxy denials in allowlist mode) cannot
  exhaust host memory. One killed from outside is reported as stopped without an exit code.
- **No `top`.** `status` counts sessions by running `agent-sandbox _sessions` in the guest. Apple container IDs are
  names (`asb-<project-id>-<name>`), so `status` prints them in full; podman keeps the 12-character hash abbreviation.
- **User namespaces in a session.** The container itself has no user namespace, but a session can create one (for
  example `unshare -U`). Read-only guest binds inherited from the sandbox stay read-only there and cannot be
  remounted writable or unmounted into view, so the protected-file overlays still hold.
- **Case-insensitive APFS.** The default macOS volume treats `.ENVRC` and `.envrc` as the same file, so a differently
  cased write can modify a read-only-protected file on the host. agent-sandbox refuses to start when the project, the
  worktree, the main `.git` or a read-write `mounts` source is on such a volume. Either keep projects on a case-sensitive
  volume (worktree mode then puts worktrees in `.agent-sandbox-worktrees` at that volume's root, since the data dir is
  on the home volume; so keep each project in a folder on the volume, not at its root):

  ```sh
  diskutil apfs addVolume <container-disk> "Case-sensitive APFS" Code
  # move the projects there, or create them there, then use that path
  ```

  When a case-sensitive target is known (`projects_dir`, which `agent-sandbox setup` records, or the only
  case-sensitive volume under `/Volumes`), a run in a terminal offers to clone the project there and continue in the
  clone; the original is not changed, and uncommitted files, stashes and linked worktrees stay behind (it lists them).
  A target whose path contains `:`, `,` or `=` is refused before cloning (a run cannot mount a project there), and
  setup neither creates nor offers such a volume. Later runs reuse the clone; when the clone is at another commit than the project, a run asks first (default No) and
  refuses without a terminal. Or set `allow_case_insensitive_fs = true` in `~/.config/agent-sandbox/config.toml` (global only; a project config
  setting it is an error) to accept detection instead of prevention: protected files are hashed before each session,
  changes are reported afterwards even on a case-sensitive volume (the opt-in enables the folded scan and baseline
  independently of the filesystem detection), and the post-session scan matches the deny-list and nested `.GIT`
  case-insensitively (directory deny-list overlays stay read-only; only file entries have the case bypass). Each mounted tree (the
  project root or each worktree) keeps its own baseline; protected files that appear after it are added at startup,
  and any reported finding (including a scan-only one) makes deleting the findings file the acceptance for the next
  snapshot. A clean session replaces only its own tree's baseline even if another tree has findings recorded; a
  corrupt baseline object or legacy map with non-absolute keys is rejected, and a missing state lock still prints the
  current findings warning. `--strict` blocks until you do. This is a documented residual risk, not equivalent
  protection.
- **Builder flake.** Apple `container`'s BuildKit builder can occasionally wedge (`container build` hangs, its logs
  repeat `reset healthcheck failure`). Interrupt it, run `container builder delete` and retry; a failed or
  interrupted build names this fix. agent-sandbox does not delete the builder itself, since that drops its cache.

`make integration` on macOS runs the Apple-container tests (first session and escape attempts, network modes, case
gate, lifecycle, worktrees, mounts); the podman integration suite is Linux-only.

## Secrets

Each project gets its own home state (a podman named volume on Linux; a host directory bind-mounted on macOS), so a
`claude login` or `opencode auth login` inside one sandbox does not carry over to another project, and host logins
(`~/.claude`, `~/.config/opencode`, ...) are never mounted. Instead, agent credentials live in one store, the file
`~/.config/agent-sandbox/secrets.env` (the default) or, with `secrets_store = "keychain"` on macOS, Keychain items
under the agent-sandbox service. They are passed to every sandbox session as environment variables:

```sh
# ~/.config/agent-sandbox/secrets.env, one KEY=value per line
CLAUDE_CODE_OAUTH_TOKEN=sk-ant-oat01-...    # from `claude setup-token`, or:
ANTHROPIC_API_KEY=sk-ant-api03-...
OPENAI_API_KEY=sk-...
```

- The file is optional. If it exists it must be a regular (not symlinked) file with mode exactly `0600`;
  otherwise agent-sandbox refuses to start and prints the `chmod` to run.
- `secrets_store = "keychain"` (macOS only) keeps the same keys as Keychain generic-password items instead of the
  file; `keychain_prompt = true` asks before every read (an error off macOS; `false` is accepted everywhere). An item
  gets that setting when it is written, so items added before you set it keep reading silently: re-run
  `agent-sandbox setup` and choose the Keychain, which offers to re-add them. `agent-sandbox setup` imports keys from the other agent
  CLIs into the selected store, and `doctor` shows what each store holds without printing values.
- It is global only. A project's `.agent-sandbox/config.toml` cannot name another env file, and `env` there is for
  non-secret settings: it is part of the repository and shown in the trust prompt.
- Names may contain letters, digits, `-`, `.`, `_` and spaces inside (no leading or trailing space). Empty names, `=`,
  NUL and control characters, other punctuation, non-ASCII characters and surrounding whitespace are refused with the
  line number and name (never the value; names are not trimmed). Reserved keys (`HOME`, `PATH`, `USER`,
  `GIT_CONFIG_*`, proxy variables such as `HTTPS_PROXY`, cache variables such as `GOCACHE`, pass-through variables
  `TERM`/`COLORTERM`/`LANG`/`ZELLIJ`, and anti-telemetry variables `DISABLE_TELEMETRY`/
  `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC`) are refused too, in config `env` and in secrets, on both Linux and
  macOS, so a secret or config entry cannot override a value agent-sandbox sets itself.
- On Linux it is read when the sandbox container starts (`podman run --env-file`); editing it does not affect a
  running sandbox, so run `agent-sandbox stop` (or `--replace`) to pick up new values. On macOS each
  `container exec` session receives the values in its own process environment, with only the key names in argv;
  PID 1 and the allowlist proxy never receive them and no secrets file is created. Editing the file takes effect on
  the next session without restarting; creating or deleting it likewise affects the next session. An empty value
  (`KEY=` or an empty Keychain item) is passed through as empty in both stores; a listed key that is missing or
  unreadable stops the start.
- On Linux, values are visible on the host to anyone who can run `podman inspect` as your user. On macOS the
  values are only in the exec process environment and are not written to disk by agent-sandbox.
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
enforces an older policy. Ctrl-C/SIGTERM during startup (before the sandbox is ready) cancels the wait, removes a
container this invocation started and its staged files, and exits 1; interactive prompts also stop on a signal, and
a second signal terminates even a command that ignores cancellation. Once the session has started, SIGINT/SIGTERM
belong to it: the wrapper is not stopped by them and always runs the post-session scan when the session ends; a
signal then only aborts a restart of the sandbox (the idle race), and the scan's engine call and state-lock wait
are bounded.

| Command | |
|---|---|
| `agent-sandbox [-n NAME [--git MODE]] [--strict] [--gc] [--replace] [-- CMD ARGS...]` | run a session; the exit code is the command's; `--replace` replaces a running sandbox whose config, git mode, image or binary is out of date; `--git ro\|worktree` overrides `git` for this run (requires `-n`, never replaces a sandbox running in another mode) |
| `agent-sandbox init [--base IMAGE] [--caches LIST]` | create `.agent-sandbox/{config.toml,Containerfile}` and trust them; `--base` sets `base` in `config.toml`; `--caches go,npm` sets `caches` (default: detected from `go.mod`/`go.work`, `package.json`, `requirements.txt`/`pyproject.toml`/`setup.py`/`setup.cfg`/`Pipfile` at the project root; `--caches=` for none); with the `go` cache the `Containerfile` installs Go from the base's packages and sets `ENV GOTOOLCHAIN=auto`, so the first build fetches it |
| `agent-sandbox trust` | review `.agent-sandbox/` against the last approved version and approve it |
| `agent-sandbox build [--no-cache] [--pull]` | rebuild images; `--pull` refreshes image and the agents |
| `agent-sandbox status [--all]` | this project's sandboxes (`--all`: every project's, plus volumes) |
| `agent-sandbox stop [-n NAME \| --all]` | stop a sandbox of this project now (`--all`: all of this project's) |
| `agent-sandbox worktree list` | worktree-mode worktrees: branch, commits ahead, dirty, running, path |
| `agent-sandbox worktree rm NAME [--force] [--delete-branch]` | remove a worktree (the branch stays by default) |
| `agent-sandbox prune KIND... [--orphaned \| --all-projects] [--base] [--force] [--dry-run] [-y]` | remove this project's `containers`, `volumes`, `images`, `state` or `all`; see [Cleaning up](#cleaning-up) |
| `agent-sandbox doctor` | read-only check of the macOS runtime, config, secrets, home seed and project (exit 1 when a check fails) |
| `agent-sandbox setup` | guided first-time macOS setup: runtime, agent keys, home seed, config edits and volumes, each step asking first |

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
mounts        = []                  # [{ src = "~/.kube/kind.yaml", dst = "~/.kube/config", ro = true }]
caches        = ["go"]              # go | npm | pip: per-project cache volumes (host dirs on macOS)
resources     = { memory = "8g", cpus = 4, pids = 4096 }
strict        = false               # refuse to start while scan findings are unresolved
git_user_name  = ""                 # worktree mode commit identity, default "agent-sandbox (<name>)"
git_user_email = ""                 # default "agent-sandbox@localhost"

# global only (~/.config/agent-sandbox/config.toml):
allow_case_insensitive_fs = false   # macOS: accept a project on a case-insensitive volume (detected, not prevented)
secrets_store  = "file"             # file (default) | keychain (macOS): where agent keys are read and written
keychain_prompt = false             # macOS Keychain: ask before every read
projects_dir   = ""                 # macOS: case-sensitive directory to clone a case-insensitive project into
```

`env` follows the same reserved-key rule as secrets (listed under [Secrets](#secrets)); wrapper-set keys cannot be
overridden. `secrets_store`, `keychain_prompt` and `projects_dir` are **global only** and documented under
[Secrets](#secrets) and [macOS (Apple container)](#macos-apple-container). `allow_case_insensitive_fs = true` is **global only** (`~/.config/agent-sandbox/config.toml`) and off by default. On macOS,
where the default APFS volume is case-insensitive, agent-sandbox refuses to start when the project, the worktree, the
main `.git` or a read-write `mounts` source lies on such a volume, unless this opt-in is set: otherwise writing
`.ENVRC` would modify the read-only-protected `.envrc` on the host. With the opt-in, protected files (including
worktree admin files and read-only files inside external read-write mounts that are guest file binds) are hashed
(including setuid/setgid/sticky mode bits, opened without following symlinks in any component; non-regular entries
such as Unix-domain sockets are skipped) before each session
and changes are reported afterwards, even when the volume is case-sensitive; the post-session scan matches the
deny-list and nested `.GIT` case-insensitively and checks every folded sibling path, so a distinct `.ENVRC` beside
`.envrc` on a case-sensitive volume is reported, and a top-level `.GIT` is expected only when the filesystem really
maps it to `.git` (one directory entry, as on a case-insensitive volume): a sole `.GIT` on a case-sensitive volume,
even with the opt-in, and a `.GIT` beside a distinct `.git` are reported. Files that appear after the baseline are
added at startup without losing old keys, a scan-only finding (a
newly created deny-list path or nested `.git`) also makes deleting the findings file the acceptance for the next
snapshot, and findings/baseline updates are serialized per project (a clean session preserves a concurrent session's
`Findings` marker; a scan-load error never deletes findings). An overlay covers a folded path only when both
spellings exist and refer to the same file (same device and inode); a missing overlay key never covers a distinct
folded sibling, so a missing `.envrc` overlay cannot hide `.ENVRC` on a case-sensitive volume. The post-session scan
also reports in-tree deny-list paths reached through a symlinked parent component (exact configured spelling and
every folded candidate discovered through that symlink's name) and protected external files reached through a
symlinked parent component as findings, because host tools follow them; snapshots still skip hashing the target.
Directory deny-list
entries stay read-only through differently cased directory aliases; only file-level binds have the case bypass. A
project config setting this key is an error.

`mounts` refuses anything that would undo the sandbox: `/`, `$HOME`, system dirs, `$XDG_RUNTIME_DIR` (the podman
socket), `~/.ssh`, `~/.gnupg`, `~/.config`, podman's storage, parents of the project, **any source that contains a
protected path** (for example a parent of `$HOME`, `$XDG_RUNTIME_DIR`, `$TMPDIR`, the data dir or container storage),
and read-write mounts of dotfiles or anything inside dot-directories under `$HOME` at any depth (stricter than
earlier releases), or `$PATH` directories. Mount
paths containing `:` or `,` are refused after `~`
expansion and symlink resolution; on macOS `=` in a mount source or destination is also refused during config
validation (Apple container's `--mount` syntax cannot express it). The project root is refused for the same
characters (on macOS including `=`). Reserved guest paths include `/run/asb*` and their `/var/run/asb*` aliases
(/var/run is a symlink to /run in the guest images). On macOS it also refuses `~/Library`, `~/.config/container`, the
whole `$TMPDIR` subtree (even when `XDG_RUNTIME_DIR` points elsewhere), `/Volumes` itself and the Data-volume roots
`/System`, `/System/Volumes` and bare `/System/Volumes/Data` (Keychains, cookies, Apple container's volume images,
and the whole host Data volume), and treats case variants, `/System/Volumes/Data/...` firmlink spellings and symlinked
spellings of all protected paths, `$HOME`, the config/data/runtime directories, the project and its data dir as the
same path. Destination paths are host-canonicalized only for validation; the configured clean expanded guest path is
returned unchanged.

`~/.config/agent-sandbox/home/`, if it exists, is copied into each new home volume/directory once (agent settings, a
`.claude.json` with onboarding done, a `.gitconfig`); later seed changes do not reach existing state.
`~/.config/agent-sandbox/base/<distro>/Containerfile` (`fedora`, `debian`, `ubuntu` or `alpine`) replaces that built-in
base image.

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
- **worktree**: the sandbox works in its own worktree (`~/.local/share/agent-sandbox/worktrees/...`; on macOS, for a
  project on a case-sensitive volume, `.agent-sandbox-worktrees/...` at the root of that volume) on branch
  `asb/<name>`, which you can see and review on the host at once. The agent can commit, amend, rebase and reset there,
  and create `asb/*` branches. It cannot move other branches, create tags, stash, change the repository config or
  hooks, or touch packed history. Not supported for reftable repositories.

`--git MODE` picks the mode for one run without editing the config. It requires `-n NAME`; a worktree it creates stays
(remove it with `worktree rm`), and later runs of that name need `--git worktree` again.

In both modes these are read-only inside the sandbox when they exist: `.agent-sandbox/`, `.git`, `.envrc`,
`.claude/settings.json`, `.claude/settings.local.json`, `.claude/hooks`, `.mcp.json`, `.opencode`, `.codex`,
`.pi`, `.vscode`, `.idea`, `.husky`, `.pre-commit-config.yaml`, `lefthook.yml`, `mise.toml`, `.nvim.lua`, `.exrc`,
the directory `core.hooksPath` points to, git config files pulled in with `include.path`/`includeIf` (created empty
if missing), and `readonly` from the config. A symlinked entry stops the sandbox from starting; in worktree mode,
`commondir`, `gitdir` and `config.worktree` must be regular non-symlink files too (`config.worktree` is created
`O_EXCL|O_NOFOLLOW`). On macOS, `_init --lock-ancestor` recursively self-binds every ancestor directory of a
read-only overlay between a writable host-bind root or host-directory-backed volume and the overlay (Apple containers
have `CAP_SYS_ADMIN`), so renaming or unlinking the parent directory fails instead of moving the read-only overlay
away and exposing a writable host path. `_init` also verifies every runtime read-only directory mount target
(`--ro-runtime`, including deny-list directory overlays such as `.claude/hooks`) is present and `ro` in
`/proc/self/mountinfo` after applying the ancestor locks and guest binds, failing closed before the ready file if it
was moved away or became writable; the concurrent-session startup rename window is a documented residual risk.
Linux containers drop `CAP_SYS_ADMIN` and the podman plan adds no ancestor-lock mounts; Linux runtime named-volume
overlays (the home/cache volumes) exist only inside the session-owned volume, not host files. The post-session scan
never follows symlinked parent components into their target, but reports the in-tree deny-list path reached through
one as a finding.

## After each session

agent-sandbox scans the project for nested `.git` directories (their config and hooks would run when you `cd` there),
for protected files the agent created, and for deny-list paths hidden behind a symlinked parent (reported without
following or hashing the target), prints a warning, and records the findings in
`~/.local/share/agent-sandbox/state/<project>/findings`. Inspect or delete the paths; delete the findings file once
reviewed (this also accepts the current protected-file state as the next baseline on a case-insensitive volume).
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
| `state` | the trust approval (you are asked again) and the post-session scan findings |
| `all` | all of the above |

`prune` lists what it will remove and asks first; without a terminal it needs `--yes`. It never removes anything a
container still uses — host-backed volume directories and networks of a project are kept if any of its container
removals failed (even if the failed container no longer appears in the listing) or a container remains — anything without agent-sandbox's labels, unknown directories or invalid
metadata under the macOS host volume store, or worktrees (use `worktree rm`). One-shot volume helper containers are
excluded from `status` and `stop --all`. Host-volume cleanup removes incomplete
volume dirs, staging/ready temp entries and metadata-only project dirs under valid metadata, staged copies are
removed even when container removal fails, and staged copies of containers that no longer exist are removed with
`containers` (a start killed between staging and container run, or a container deleted outside agent-sandbox, cannot
leave a kubeconfig copy behind). Removing a project's sole complete host volume also cleans its
same-suffix staging/ready temps and project directory; a separately planned stale item for a temp already gone is
treated as idempotent success after path validation (paths outside the project, symlinked project directories and
invalid metadata while the directory exists are still refused). Prune skips unreadable or non-directory mount-derived
`.agent-sandbox-worktrees` roots (for example hidden macOS system volumes) as absent, while errors in configured
data-dir state remain fatal. `--orphaned` judges a project by whether its directory exists, so a
project on an unmounted drive counts as deleted; check the list. For macOS host volume directories, the project root
is stored in validated metadata so `--orphaned` still recognizes projects that have no containers or named volumes
left. Volumes created by agent-sandbox versions before `prune` do not record their project's directory: `--orphaned`
names their project IDs and keeps them, and `--all-projects` removes them. A same-named existing volume without
agent-sandbox's project labels is left untouched and refused rather than migrated or deleted.

## Residual risks

agent-sandbox narrows what an agent can do; it does not make running one risk-free.

- Kernel and podman escapes are out of scope. The layers are rootless podman, user namespaces, seccomp and SELinux on
  Linux; Apple `container`'s per-sandbox VM, podman's seccomp profile and the `_session` no-new-privileges shim on
  macOS (the container has no user namespace, but a session can create one; inherited read-only binds stay read-only).
- macOS read-write single-file `mounts`: the file's whole folder is shared with the sandbox's VM (not with its
  sessions) while it runs; only folders that could be mounted read-write themselves are accepted, and the folder is
  revalidated (resolution, type and the share rules) immediately before the container starts.
- macOS directory bind sources and nested targets: host-volume directories (created by `ensureVolumes` after lowering)
  are checked lexically as clean paths inside `<data>/volumes` during lowering and revalidated at `Stage` after
  creation; all directory bind sources are revalidated immediately before `container run`, and
  every directory bind destination nested under another host-directory bind (home/cache volumes and writable
  external mounts) is checked no-follow against the deepest covering host directory, refusing symlink or
  non-directory components. Apple's CLI opens directory paths in the runtime afterwards, so a concurrent host
  writer able to replace a source or a session of the same project sharing an outer directory in that narrow
  window is a residual TOCTOU risk. In addition, Apple applies read-only directory mounts before `_init` runs; after
  applying the ancestor locks and guest binds `_init` verifies every expected runtime read-only directory target is
  present and `ro` in `/proc/self/mountinfo` and fails closed before ready otherwise, but a concurrent session of the
  same project can still rename an ancestor in the window between the runtime mount and the `_init` locks.
- macOS with `allow_case_insensitive_fs = true`: on a case-insensitive volume, a protected file can be modified through
  a differently cased name (directory deny-list overlays stay read-only; file entries are affected). This is detected
  after the session, not prevented; deleting the findings file after reviewing accepts the current protected files,
  and protected files that appeared since the baseline are added at startup and reported on later changes.
- The agent can read the tokens in `secrets.env`. In `open` and `restricted` mode it can send them anywhere. They are
  shared by all projects, so a leaked token is a leak for all of them. On macOS the values are passed in the exec
  process environment, which a process running as your user could read; the agent can still read the tokens.
- `allowlist` reduces exfiltration but does not stop it: the agent can send data through an allowed API, for example
  with an attacker's API key.
- `open` mode can reach the host through `host.containers.internal` (Linux) or the sandbox network's gateway
  (`x.y.z.1`, macOS), and the LAN.
- `restricted` and `allowlist` block the host's own addresses as they were when the sandbox started. An address the
  host gains later (a VPN coming up, another network) stays reachable until the sandbox restarts (`stop`).
- Protected paths that did not exist when the sandbox started are not protected; the post-session scan only detects
  them.
- An approved project Containerfile runs its `RUN` steps on the host with podman's unrestricted build network
  (on macOS, in Apple's BuildKit builder VM on the `default` network). Review
  it like any script you run.
- The agent can change any project file, including build scripts, `Makefile`, `package.json` scripts and tests that
  you later run on the host. Review diffs before running project code on the host.
- Worktree mode: the agent can overwrite or delete loose objects the host has not packed yet. `--gc` packs them first.
- Named sandboxes of one project share its home and cache volumes/state (named volumes on Linux, host directories
  on macOS), so state one session plants persists into later sessions of the same project (never of another
  project).
- A session can leave a background process running, which keeps the sandbox from going idle; `stop` ends it.
