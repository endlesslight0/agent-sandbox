# agent-sandbox: design

Date: 2026-11-12
Status: approved design, revised 2026-11-13 after security review; implemented
Module: `k8c.io/agent-sandbox` (Go 1.27, single module)

## 1. Purpose and threat model

`agent-sandbox` is a CLI wrapper around a container runtime: rootless podman on Linux and Apple `container` on
macOS (section 12). It runs AI coding agents (`claude`, `opencode`, `pi`, ...) in permissive mode, in a per-project
container that can see only the project.

The adversary is the agent itself, which may be wrong, prompt-injected, or overeager. The agent may do anything inside
the project. Outside the project it should be able to do as little as possible:

- no access to host secrets (`~/.ssh`, `~/.gnupg`, cloud credentials, other repos, host agent config);
- no path to code execution on the host, either directly or by planting files that the host runs later;
- no lateral movement to the host or LAN by default;
- optionally, no exfiltration (allowlist network mode);
- no persistent state inside the sandbox beyond what the user put in the image, the project, and the project's own
  volumes (named volumes on Linux, host-backed directories on macOS);
- no state shared between the sandboxes of different projects, so an agent in project A cannot plant anything that
  runs in project B's sandbox.

Non-goals: protecting against kernel or runtime escapes (rootless podman, user namespaces, seccomp and SELinux on
Linux; Apple container's per-sandbox VM and the `_session` shim on macOS), multi-user setups, Docker support, Windows,
Intel Macs, and podman/Podman Desktop on macOS.

Primary target host: Fedora, rootless podman 6.x, SELinux enforcing, ext4/btrfs. Secondary: macOS 26+ on Apple silicon,
Apple `container` 1.8+ (section 12).

## 2. CLI and project identity

### 2.1 Project resolution

- Project root: walk up from `$PWD` to the first directory containing a `.git` entry (a directory or a file). If none
  is found, use `$PWD`. Do this in Go and **never invoke host `git` for discovery**, because a hostile repo's
  `core.fsmonitor` and similar settings must never run on the host. Where host `git` is unavoidable (worktree mode),
  it is always run hardened (section 5.4).
- The project root is refused when it is `$HOME` or above it (a dotfiles repo with `~/.git` would otherwise make the
  whole home the project), when it overlaps the agent-sandbox config dir, the data dir, `$XDG_RUNTIME_DIR`, `~/.ssh`
  or `~/.gnupg` (and on macOS `$TMPDIR` and `.agent-sandbox-worktrees` at its volume's root, section 5.3), or when it
  contains `:` or `,` (podman's `-v` syntax cannot express them), or on macOS `=` (Apple container's `--mount`
  syntax cannot express it) or is a `/.vol` alias.
- Project ID: `<basename(root)>-<hex(sha256(abs root path))[:8]>`. Two checkouts of the same repo get two separate
  sandboxes.
- Sandbox name: `-n/--name NAME`, default `default`.
- Container name: `asb-<project-id>-<name>`.
- Labels. This table is the only list of them, and `internal/labels` is their only definition in code; everything
  else refers to these. Objects are found by label and never by parsing names. Keys and values never change: a
  container, volume or image an older version created would no longer be found or pruned.

  | Label                      | Value                                                   | On                                         |
  |----------------------------|---------------------------------------------------------|--------------------------------------------|
  | `agent-sandbox`            | `1`                                                     | containers, volumes, networks, images      |
  | `agent-sandbox.project`    | absolute project root                                   | containers, volumes, networks, project images |
  | `agent-sandbox.project-id` | project ID                                              | containers, volumes, networks, project images |
  | `agent-sandbox.name`       | sandbox name                                            | containers, networks                       |
  | `agent-sandbox.git-mode`   | `ro` or `worktree`                                      | containers                                 |
  | `agent-sandbox.image-id`   | runtime image ID the container was started from          | containers                                 |
  | `agent-sandbox.binary`     | sha256 of the agent-sandbox binary that started it      | containers                                 |
  | `agent-sandbox.config`     | hash of the policy the container enforces (section 2.4) | containers                                 |
  | `agent-sandbox.kind`       | `base` or `project` (section 3.3)                       | images                                     |
  | `agent-sandbox.volume`     | volume name                                             | one-shot volume helper containers (3.5, 12.3) |

  A sandbox is looked up by `project-id` and `name`. `project-id` finds a project's volumes for cleanup, and
  `project` lets `prune --orphaned` tell whether the project still exists (section 2.5); volumes from before the
  `project` label have only the ID. A project image inherits its base's labels and overrides `kind`. Networks are
  Apple container's per-sandbox networks (section 12.5), named after their container, with `name` set to the sandbox
  name. `status` and `stop --all` exclude containers with the `volume` label: they are one-shot helpers, not
  sandboxes. One-shot volume helpers (init on Linux/old volumes, migration on Apple container) carry the volume's project
  labels plus `volume`, which names the volume they work on, so leftovers from an interrupted helper are found by
  label (section 3.5). Host-directory-backed volumes on macOS are not engine volume objects; their project metadata
  lives under `<data>/volumes/<project-id>/.project` (section 3.5).

### 2.2 Paths inside the container

- `ro` mode: the project is mounted at its **host absolute path**, so error messages, `file:line` links and Go paths
  match the host.
- `worktree` mode: the worktree is mounted at **its own real host path**, and the main `<root>/.git` is mounted at its
  real host path (see section 5).
- The cwd is preserved relative to the root: running from `<root>/pkg/tasks` gives a container workdir of
  `<mounted root>/pkg/tasks`. If the relative dir does not exist in the worktree, fall back to the worktree root.
- `$HOME` inside the container is the host user's home path (what `--userns=keep-id` sets up); normally the project
  mount nests under it as on the host. The home volume is mounted at the raw `$HOME` spelling even when `$HOME` is a
  symlink on the host (sessions use that guest path), while the project always stays mounted at its real host
  absolute path. When `$HOME` is a symlink and the project lies under the resolved real home, the guest project mount
  is therefore not lexically nested under the raw guest `$HOME` path; the resolved canonical `$HOME` is used only for
  host-side protected-path and overlap comparisons.

### 2.3 Commands

```
agent-sandbox [-n NAME [--git MODE]] [--strict] [--gc] [--replace] [-- CMD ARGS...]   # main entry: ensure image, ensure running, exec
agent-sandbox init [--base IMAGE] [--caches LIST]     # scaffold .agent-sandbox/{config.toml,Containerfile}; auto-trust
agent-sandbox trust                                   # show diff of .agent-sandbox/ vs last approved snapshot, approve
agent-sandbox build [--no-cache] [--pull]             # force image build; --pull refreshes base + agent versions
agent-sandbox status [--all]                          # sandboxes for this project (or all, plus volumes): name, container ID, state, uptime, sessions, stale, git mode, project
agent-sandbox stop [-n NAME | --all]                  # stop now instead of waiting for idle; --all = every sandbox of this project
agent-sandbox worktree list                           # name, branch, ahead of HEAD, dirty, running, path
agent-sandbox worktree rm NAME [--force] [--delete-branch]
agent-sandbox prune {containers|volumes|images|state|all}... [--orphaned | --all-projects] [--base] [--force] [--dry-run] [-y]
```

- Without `-- CMD`, run `command` from the config, or `bash -l` if it is unset. Unknown positional arguments are an
  error, so they are never treated as a command.
- `--git ro|worktree` overrides the config's `git` for this invocation only; nothing is saved. It requires an explicit
  `-n NAME`, so a one-off mode never lands on the default sandbox. A running sandbox of that name in another git mode
  is refused even with `--replace` (pick another name). A worktree created this way outlives the run like any other
  (section 5.3); later runs of that name need `--git worktree` again.
- A TTY is allocated (`-it`) only when stdin is a terminal, so `echo ... | agent-sandbox -- claude -p` works.
- The exit code of the exec'd command is passed through.
- An `asb` symlink to the binary behaves the same.
- `status`: sessions are the container's processes other than PID 1 and the proxy (from `podman top` on Linux; on
  macOS by running `agent-sandbox _sessions` in the guest). A sandbox is
  stale when it runs another agent-sandbox binary, or an image whose tag a newer build has taken. The CONTAINER
  column abbreviates podman hash IDs to 12 characters; engines whose container IDs are names (Apple container's
  `asb-<project-id>-<name>`) display the full ID via the engine capability so sandboxes of one project stay distinct.
  `status --all` also
  lists each project's home/cache state by logical name: named runtime volumes on Linux and host-directory-backed
  volumes under the data dir on macOS (section 3.5).
- `init` writes a fully commented `config.toml` and a `Containerfile` with only `ARG BASE_IMAGE` / `FROM ${BASE_IMAGE}`
  (plus a commented install example in the base's package manager), then records them as trusted; it refuses if
  `.agent-sandbox/` exists. `--base` (one of the bases in section 3.3) is written to `config.toml` as `base`; without
  it `base` stays commented, so the global config or the default applies. `--caches` (comma-separated presets from
  section 3.5) is written as `caches`. Without it, init detects presets from regular files at the project root only:
  `go.mod`/`go.work` → `go`, `package.json` → `npm`, `requirements.txt`/`pyproject.toml`/`setup.py`/`setup.cfg`/
  `Pipfile` → `pip`; `--caches=` writes none. Detection is a plain `stat`, no git. With neither key set, `caches`
  stays commented. These are the only keys init uncomments.
- `stop --all` visits every sandbox of the project even if stopping or cleaning up one fails, prints `stopped NAME`
  for each success, and returns the joined errors (stopping early on context cancellation).
- `worktree rm` with `--force` also stops a running sandbox and discards uncommitted changes. If the worktree
  directory is already gone, it runs `git worktree prune`.
- `prune` without a kind prints its help. See section 2.5.

### 2.4 Main flow

1. Resolve the project root, project ID and sandbox name. Take a shared `flock` on
   `$XDG_RUNTIME_DIR/agent-sandbox/prune.lock`, held until step 6 is done (section 2.5).
2. Load and merge the config. Check trust (section 3.4); fail if not trusted.
3. In worktree mode, ensure the worktree exists (section 5).
4. Compute the image hash and build the base and project images if missing (section 3.3). Builds run under
   `flock` on `$XDG_RUNTIME_DIR/agent-sandbox/build-<project-id>.lock` (and `build-base.lock` for the base image), so
   parallel invocations build each tag once.
5. Take `flock` on `$XDG_RUNTIME_DIR/agent-sandbox/<container>.lock`.
6. Find the container by labels:
   - running with a different git mode while the mode comes from `--git`: refuse, even with `--replace`, and ask for
     another `-n NAME`;
   - running with a different git mode, or a different (or no) `agent-sandbox.config` label (section 2.1): refuse and
     ask for `agent-sandbox stop -n NAME` (or `--replace`). The label is a sha256 of the engine's `run` argv without
     the labels, the image, the content-addressed path of the staged agent-sandbox binary and the `--host-addr`
     values, so it covers the network mode, `allow_cidrs`, `allow_domains`, `idle_timeout`, mounts and deny-list
     overlays, resources and the secrets env file path on both engines while a new binary only makes the sandbox
     stale (below). Credential profiles (section 3.6) are not part of it: they are per session, not container
     policy, and never appear in the `run` argv. On Apple container the hash also includes the host source of every staged read-only file in mount
     order (section 12.3), and staged binary sources are normalized on both engines. A sandbox started under an older
     policy would not enforce the current policy; with `--replace`, stop and remove it instead and continue as if
     absent (its other sessions end);
   - running with the same image ID and binary hash: prove it is ready (below) and use it;
   - running with a different image ID or binary hash: warn
     `sandbox runs an older image or agent-sandbox binary; 'agent-sandbox stop -n NAME' or --replace to pick up the new one` and use it anyway
     after the ready check; with `--replace`, stop and remove it and continue as if absent;
   - a running container is reusable only after the ready probe (section 4.2) succeeds: a previous invocation may
     have been interrupted while `_init` was still applying setup, so a running container is not assumed ready.
     Wait up to the ready timeout. If a reused container stops before the probe succeeds, clean it up as an exited
     container and start a fresh one as if absent. A freshly started container that exits or times out prints its
     logs and is removed as a failed start; a reused running sandbox with active sessions or an unreadable session
     count is not force-removed on timeout. Ctrl-C cancellation returns a cancelled context as the error;
   - exited (idle exit, `_init` failure, crash): if its exit code is non-zero, print its engine logs; remove it and
     continue as if absent;
   - absent: ensure the project volumes exist and are initialized (section 3.5), run the container (section 4.1 or
     12.3), then wait for ready (section 4.2). Right before the run, still under the lock and with no container of
     this sandbox left, step 3 and the deny-list and worktree admin checks (sections 5.2, 5.3) run again and the
     mount plan and argv are rebuilt from them (`Sandbox.Replan`). The first pass can run while an old sandbox's
     agent is still active (a `--replace`, or a sandbox that went idle since), so its `lstat` checks could have been
     raced: a file swapped for a symlink after the check would be bind-mounted, exposing its target. Except when it
     creates a fresh worktree, the first pass therefore creates nothing on the host: missing `core.hooksPath`
     directories and git config include files are only created in the second pass. On the podman path step 6 is also
     serialized per project by `flock` on `$XDG_RUNTIME_DIR/agent-sandbox/project-<project-id>.lock` inside
     `Sandbox.ensure`, including the retry below, so no new sandbox of the project can start between the `--gc`
     symlink check and `git gc`; on Apple container the sandbox lock is held from network ensure through the
     container start instead (section 12.5).
7. Release the lock. Exec the command (section 4.3).
8. After the exec returns, run the post-session scan (section 7) and exit with the command's exit code.

If the container vanishes between step 6 and the exec (the idle race), retry steps 5–7 exactly once, again under a
shared prune lock. This relies on podman's exit 125 for its own failures; on Apple container there is no such retry
(section 12.3).

### 2.5 Prune

`prune` removes what agent-sandbox leaves behind. Kinds, any number of them:

- `containers`: sandbox containers. Stopped ones only; `--force` also stops running ones, ending their sessions.
  Leftover one-shot volume helper containers (init/migration, label `agent-sandbox.volume`, section 2.1) have no
  sessions and are removed even while they still look running. Staged read-only file copies (Apple, section 12.3)
  under `<data>/staged/<container>` whose container no longer exists are removed too: a start killed between staging
  and container run, or a container removed outside agent-sandbox, must not leave a kubeconfig copy behind. Only
  single-component entries named like a container are considered, a listed container's copies are kept (they go
  with it), and an entry that is a symlink is unlinked itself, never followed. The container-name directory is a
  cleanup-only naming convention, not label reconstruction: an explicit project scope selects only entries whose
  name matches that project ID, while `--orphaned` and `--all-projects` remove every staged entry whose container is
  gone (a staged copy is useless without its container, even when its project root or ID is unknown).
- `volumes`: home and cache state (section 3.5): named runtime volumes on Linux, host directories under
  `<data>/volumes/<project-id>/` on macOS. Kept while any container of their project remains, so with a running
  sandbox they need `containers --force` in the same run. Host directories are removed only when their project
  metadata is valid and their path is exactly inside the volume store; incomplete volume dirs, staging/ready temp
  entries and metadata-only project dirs under valid metadata are cleaned too. Unknown directories and corrupt
  metadata are left alone. Removing a project's sole complete host volume also cleans its same-suffix staging/ready
  temps and project directory; a separately planned stale entry whose project directory is already gone is treated
  as idempotently absent after path-shape validation (paths outside the project, symlinked project directories and
  invalid metadata while the directory exists are still refused).
- `images`: project image tags, and untagged images labelled as that project's. Base images (tagged, and untagged
  ones labelled `kind=base`, left behind by `build --pull`) only with `--base`, since every project shares them.
- `state`: the trust record (`trust/<id>/`, so the next run asks again), the scan findings and protected-file
  baselines (`state/<id>/`).
- `all`: all four.

Scope: this project by default; `--orphaned` selects projects whose root no longer exists (`lstat` says it does not;
any other error counts as existing, and a root on an unmounted drive counts as gone); `--all-projects` selects every
project and works outside any project. A project's root comes from the `agent-sandbox.project` label on its
containers, volumes or project images, or from the validated `.project` metadata of a host-directory-backed volume
store (including stale entries), and is used only if it hashes to the project ID. `--orphaned` keeps everything of a
project whose root is not recorded anywhere (from before the volume label) and names those IDs. Invalid/unknown host
volume directories are skipped, never removed.

Rules:

- Objects are listed by the `agent-sandbox=1` label (section 2.1) or, for image tags, by agent-sandbox's own
  repositories (`localhost/agent-sandbox-base`, `localhost/asb-<project-id>`), and removed one by one by name or ID. No
  `podman system prune`, `image prune` or `volume prune` (nor global engine prune), which would reach other objects.
- Nothing a container uses is removed: images whose runtime container count (minus containers removed in the same
  run) is non-zero are kept, `volume rm` and `rmi` run without `--force` (`volume rm --force` would also remove the
  containers using the volume), and the runtime's refusal is reported as a failure. Host-backed volume directories and
  networks of a project are kept if any of its container removals failed (even if the container no longer appears
  in the listing) or a container of it still exists; staged copies are still removed even when container removal
  fails, and a network is removed only when its container is gone. Staged copy entries of containers that no longer
  exist are planned with `containers` (after the container listing, under the prune lock), so an orphaned staging
  directory is cleaned even when its container was removed outside agent-sandbox.
- Worktrees (`worktrees/<id>/` in the data dir, and `.agent-sandbox-worktrees/<id>/` at the root of every mounted local
  volume, section 5.3) are never removed, since they may hold uncommitted work; they are listed as kept. Mount-derived
  worktree roots are scanned best-effort: permission errors (`EACCES`/`EPERM`) and non-directory entries (`ENOTDIR`)
  for a local mount's `.agent-sandbox-worktrees` are treated as absent (ordinary macOS system mounts such as
  `/System/Volumes/Preboot` are inaccessible to a normal user), while errors reading the configured data-dir paths
  remain fatal.
- The plan is a pure function of the listing (`internal/prune`), so `--dry-run` shows exactly what would go.
- `prune` lists the plan and asks `[y/N]`; without a terminal it refuses unless `--yes` (or `--dry-run`) is given.
  Home volumes are marked as holding the agents' state and history.
- Listing and the question happen without a lock. After confirmation, `prune` takes `prune.lock` exclusively
  (printing that it waits, if it must), lists and plans again, and removes only what was listed and is still in the
  plan: a sandbox started meanwhile keeps what it uses. The main flow (steps 1–6), `build`, `trust` and `init` hold
  the lock shared, so a trust record, image or volume is never removed between its check and its use; in
  particular `podman run` never auto-creates a pruned volume without the ownership fix.
- A trust record is removed hash first, so an interrupted removal leaves the project untrusted.
- Items that fail are reported and the rest continue; the exit code is non-zero if any failed.

## 3. Configuration, images, trust

### 3.1 Config files

- Global: `~/.config/agent-sandbox/config.toml`. Always trusted, never visible in the container.
- Directories follow `XDG_CONFIG_HOME` / `XDG_DATA_HOME`. `AGENT_SANDBOX_CONFIG_DIR` and `AGENT_SANDBOX_DATA_DIR`
  override only agent-sandbox's own directories (the integration tests use them): changing the XDG variables would
  also move podman's configuration and image store.
- Project: `<root>/.agent-sandbox/config.toml`. Gated by trust. In `ro` mode it is visible read-only in the
  container (deny-list, section 5.2). In worktree mode the host root's copy, which is the one actually used, is not
  mounted; the worktree's own checked-out copy is overlaid read-only like any deny-list path.
- Merging: project scalars override global ones. Lists are concatenated and deduplicated. Maps are merged with the
  project key winning.
- Config is **always read from the host project root**, never from a worktree's copy, and as approved: the project
  config is loaded from the trust snapshot (section 3.4), not the live file, which the agent of a running sandbox may
  have changed since the trust check.

```toml
base          = "fedora:45"         # fedora:45 (default) | debian:12 | ubuntu:26.04 | alpine:3, see 3.3
command       = ["claude"]          # default exec target
network       = "restricted"        # restricted (default) | open | allowlist
allow_cidrs   = []                  # restricted mode: extra reachable private CIDRs / host IPs
allow_domains = []                  # allowlist mode; merged with global defaults
git           = "ro"                # ro (default) | worktree
idle_timeout  = "10m"
readonly      = []                  # extra read-only overlays (project-relative), on top of the built-in deny-list
worktree_copy = []                  # worktree mode: untracked files/dirs copied from root into a new worktree
env           = {}                  # extra env for sessions (reserved keys refused, see validation)
profile       = "claude"            # keychain credential profile for sessions, see 3.6; "" for none
mounts        = []                  # [{ src = "~/.kube/kind.yaml", dst = "~/.kube/config", ro = true }]
caches        = ["go"]              # presets, see 3.5; volumes are per project
resources     = { memory = "8g", cpus = 4, pids = 4096 }
strict        = false               # see section 7
git_user_name  = ""                 # worktree mode commit identity; default "agent-sandbox (<name>)"
git_user_email = ""                 # default "agent-sandbox@localhost"
```

The built-in global defaults for `allow_domains` cover only the agent API and auth endpoints: `api.anthropic.com`,
`claude.ai`, `console.anthropic.com` (Claude Code); `api.openai.com`, `auth.openai.com`, `chatgpt.com` (codex);
`opencode.ai`, `models.dev` (opencode's service and model catalog). They live in `internal/config/domains.go`.
Keep the list in one Go file so it is easy to audit. Telemetry endpoints are excluded on purpose. Shared third-party
services such as `sentry.io` are open exfiltration channels, because anyone can create a project there. Sessions set
`DISABLE_TELEMETRY=1` / `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1` so agents do not hang on blocked telemetry.

Validation:

- Unknown keys are an error.
- `base`, `network`, `git` and `caches` values must be from the known sets.
- `mounts[].src` is resolved (`~` expanded, symlinks resolved) and then refused when:
  - it is `/` or `$HOME` itself, or contains `$HOME` or any protected path (an ancestor of `$HOME`, `$XDG_RUNTIME_DIR`,
    `$TMPDIR`, the data dir, container storage or a system directory is refused too, since the sandbox would see the
    protected subtree through it);
  - it is under or contains `/etc`, `/usr`, `/boot`, `/proc`, `/sys`, `/dev`, `/run`, `/var/run`, `$XDG_RUNTIME_DIR`
    (the podman socket there is a full host escape, and `ro` does not stop `connect()` on a socket), `~/.ssh`,
    `~/.gnupg`, `~/.config`, `~/.local/share/containers` or the agent-sandbox data dir
    `~/.local/share/agent-sandbox`; on macOS also `~/Library`, `~/.config/container`, `$TMPDIR`, `/Volumes` itself,
    and the Data-volume roots `/System`, `/System/Volumes` and bare `/System/Volumes/Data` (section 12);
  - on macOS, it overlaps `.agent-sandbox-worktrees` at the root of its own volume, where worktrees may live (section
    5.3), whether that folder exists yet or not;
  - it is an **ancestor** of the project root or of the data dir (mounting `~/src` read-write would bypass the `.git`
    and deny-list overlays), or lies **inside** the project root (mounting `<root>/.git` separately would do the
    same);
  - the mount is read-write and `src` is a dotfile under `$HOME` or lies inside a dot-directory under `$HOME` at
    any depth (`~/.bashrc`, `~/.profile`, `~/.local/bin`, `~/notes/.hidden/todo.txt`, ...), or overlaps a
    directory on the host `$PATH` (`~/bin`); this is stricter than earlier releases on every host;
  - the resolved `src` or expanded `dst` contains `:` or `,`; on macOS both also refuse `=` during validation
    (and lowering keeps the same fail-closed check), because Apple container's `--mount` syntax cannot express it.
  On macOS source and destination comparisons resolve the on-disk case, the `/System/Volumes/Data` firmlink spelling
  (and the bare Data-volume root and its `/System`/`/System/Volumes` ancestors as `/`) and symlinked spellings of
  `$HOME`, a config/data/runtime directory, the project and the data dir (section 12.6), so another spelling of a
  protected path is refused too; `/.vol` aliases are refused as sources and project roots. The resolved source is
  returned, but the destination is a guest path: it is validated through a canonicalized copy and returned as its
  clean expanded spelling, never rewritten to a host directory's case. The whole `$TMPDIR` subtree (and ancestors
  containing it) is protected even when `XDG_RUNTIME_DIR` points elsewhere.
- `mounts[].dst` must be absolute after `~` expansion. It must not be `/` or `$HOME` (the home volume), must not lie
  inside the project root, the agent-sandbox data dir or a path containing a `.agent-sandbox-worktrees` component
  (worktrees are mounted from there; section 5.3), and must neither lie inside
  nor contain `/usr/local/bin/agent-sandbox`, `/cache`, `/run/asb` (and its `/var/run/asb` alias; `/var/run` is a
  symlink to `/run` in the guest images, so reserved guest paths are normalized across that alias), `/proc`, `/sys` or
  `/dev` (on macOS also `/opt/agent-sandbox/bin`, `/run/asb-files` and `/run/asb-shares` and their `/var/run` aliases,
  section 12.3): a mount on `/run` could hold a stale `/run/asb/ready` and let a session start before the network
  rules are applied.
- `env` keys must match `[A-Za-z_][A-Za-z0-9_]*` and must not set reserved keys: `HOME`, `PATH`, `USER`, any
  `GIT_CONFIG*` key, `HTTP_PROXY`, `HTTPS_PROXY`, `http_proxy`, `https_proxy`, `NO_PROXY`, `no_proxy`, or any env
  var a cache preset sets (`GOMODCACHE`, `GOCACHE`, `npm_config_cache`, `PIP_CACHE_DIR`). Pass-through variables
  (`TERM`, `COLORTERM`, `LANG`, `ZELLIJ`) and anti-telemetry defaults are passed to sessions (section 4.3) but are
  not refused by config validation.
- `profile` is `""` or a profile name (`[a-z0-9][a-z0-9-]{0,30}`); a project `profile = ""` disables a global one.
  The profile's existence is checked when a session starts, not at load (section 3.6).
- `allow_case_insensitive_fs` is global only; setting it in a project config is an error (macOS, section 12).
- `resources.memory` must match a size like `8g` or `512m`; `resources.cpus` and `resources.pids` must be positive,
  and on macOS `resources.cpus` must be a whole number (Apple container's `--cpus` takes an integer).

### 3.2 Secrets

`~/.config/agent-sandbox/secrets.env` is optional and global only: a project's `.agent-sandbox/config.toml` cannot
name another env file, and `env` there is for non-secret settings. If the file exists it must be a regular file (not
a symlink) with mode exactly `0600`; otherwise agent-sandbox refuses to start and prints the `chmod` to run. Its
contents are read by the runtime's native `--env-file` support: `podman run --env-file <file>` on Linux and
`container run --env-file <file>` on macOS. Since home volumes are per project (section 3.5), this is the way to
authenticate agents once for all projects: it holds `CLAUDE_CODE_OAUTH_TOKEN` (from `claude setup-token`) or
`ANTHROPIC_API_KEY`, plus the equivalent tokens for codex and opencode. agent-sandbox does not parse, rewrite or
validate the contents (key names, reserved keys or values).

The file is read when the sandbox container starts and is passed to its PID 1 and session environment (and may be
inherited by the allowlist proxy inside the container). Editing it does not affect a running sandbox; run
`agent-sandbox stop` (or `--replace`) to pick up new values. Creating or deleting it changes the run argv and
therefore the sandbox's `agent-sandbox.config` hash on both engines, so new sessions are refused until the sandbox is
restarted (`stop`, or `--replace`). Values are visible on the host to anyone who can inspect the container as the
user: `podman inspect` on Linux, `container inspect` on macOS. The agent can read these tokens (section 11).

### 3.3 Images

**Base image**

- The config key `base` selects one of four bases: `fedora:45` (default), `debian:12`, `ubuntu:26.04`, `alpine:3`.
  Each has its own Containerfile, embedded in the binary (`go:embed`) at `internal/image/base/<distro>/Containerfile`,
  where `<distro>` is the part before the colon. `~/.config/agent-sandbox/base/<distro>/Containerfile` overrides one
  base, and the build context is that directory. `~/.config/agent-sandbox/base/Containerfile` (the override location
  before there was a choice) is refused with an error rather than silently ignored.
- Contents: git, ripgrep, fd, jq, curl, make, gcc, procps, less, ca-certificates, gh, python3, plus the agents
  `claude`, `opencode` and `pi` **baked into the image with auto-update disabled** (for example
  `DISABLE_AUTOUPDATER=1` in the image env). Agents live in the image rather than the home volume, so an agent
  cannot replace its own binary persistently. The agents need Node.js >= 22.19, and each Containerfile fails the
  build on an older one. Debian 12's Node.js is too old, so the Debian and Ubuntu bases copy node and npm from the
  official `node:24-bookworm-slim` image. The Ubuntu base deletes the image's `ubuntu` user (uid 1000), which would
  otherwise take the place of the session user's passwd entry under `--userns=keep-id`. The Alpine base adds bash
  (the default session command) and GNU coreutils (the volume init's `cp --preserve`).
- Tag: `localhost/agent-sandbox-base:<hash>`, where `<hash>` is sha256 of the context files, so each base has its
  own tag.
- `build --pull` passes `--pull=always --no-cache` to refresh both the distribution image and the agent versions.
  The tag stays the same but the image ID changes, which is why stale detection compares image IDs, not tags.

**Project image**

- Built only if `<root>/.agent-sandbox/Containerfile` exists. It must use:

  ```Dockerfile
  ARG BASE_IMAGE
  FROM ${BASE_IMAGE}
  ```

  The wrapper passes `--build-arg BASE_IMAGE=localhost/agent-sandbox-base:<hash>`.
- The final stage must be `FROM ${BASE_IMAGE}` (or `$BASE_IMAGE`); earlier stages of a multi-stage build may use
  other images. Anything else is refused before building.
- Build context: **the trusted snapshot of `<root>/.agent-sandbox/`** (section 3.4), never the live directory and
  never the whole repo, so the image is built from exactly what was approved.
- Tag: `localhost/asb-<project-id>:<hash>`, where `<hash>` is sha256 of the base image ID plus all context files
  (sorted path, mode and content). Tags use the first 16 hex characters.
- `build --pull` refreshes the base image; the project build then only drops its cache (`--no-cache`), since
  `--pull=always` would try to pull the local base image from a registry.
- After a successful build, remove older `localhost/asb-<project-id>:*` tags that no running container uses (podman
  refuses to remove an image a container uses).
- `build` is gated by trust like the main command; it never builds an unapproved Containerfile.
- Labels: builds pass the image labels of section 2.1. They let `prune` recognise an image after a newer build took
  its tag. Labels are not part of the tag hash, so images built before them keep their tags.
- If there is no project Containerfile, run the base image directly.

Build output is streamed to the terminal. A failed build exits non-zero and never touches a running container.

### 3.4 Trust

- `.agent-sandbox/` is first copied to a staging dir in the store; hashing, the diff, approval and the project
  image build all use copies, so what is approved is exactly what is used. Only regular files and directories are
  allowed: a symlink (or the directory itself being one) is refused, so the build context cannot reach outside.
- The trust hash is sha256 over every file in the copy (sorted relative path, mode and content).
- Store: `~/.local/share/agent-sandbox/trust/<project-id>/`, containing `hash` plus `snapshot/`, a copy of the last
  approved files. Approval swaps the staging dir in as `snapshot/` and writes `hash` last, so an interrupted
  approval asks again.
- If the hash is missing or different:
  - TTY: show a unified diff against the snapshot (everything is new on first sight), print a summary of the
    security-relevant settings (`network`, `allow_cidrs`, `allow_domains`, `git`, `mounts`, `readonly`, `env`,
    `worktree_copy`, `profile`, the Containerfile, and the global-only `allow_case_insensitive_fs`) and ask `y/N`. On yes,
    update the store.
  - No TTY: exit 1 with `untrusted sandbox config; run 'agent-sandbox trust'`.
- The prompt needs a terminal on both stdin and stderr.
- `agent-sandbox trust` runs the same prompt explicitly.
- `agent-sandbox init` writes the files and records them as trusted.
- If the project has no `.agent-sandbox/`, it is implicitly trusted (only global config applies). A `config.toml`
  that appears after the check is ignored for that run. When the global-only `allow_case_insensitive_fs = true` is set,
  the prompt also shows that opt-in and its consequence (detection after the session instead of prevention).

### 3.5 Volumes and caches

All volumes/state are **per project** and shared only by the named sandboxes of that one project. Nothing writable
is shared between projects: a shared home would let an agent in project A plant `~/.claude/settings.json` hooks,
`mcpServers` in `~/.claude.json`, `~/.bashrc` or `~/.gitconfig` that then run in project B's sandbox, and a shared
`GOCACHE` or `GOMODCACHE` could be poisoned the same way.

- Home state, mounted at `$HOME`: `asb-<project-id>-home` is a named podman volume on Linux and a per-project host
  directory under `<data>/volumes/<project-id>/home` bind-mounted on macOS (Apple container, section 3.5). The home
  volume destination is the raw `$HOME` spelling (session HOME), even when `$HOME` is a host symlink; the resolved
  canonical path is only used for host-side comparisons. It holds
  agent settings, transcripts and shell history for this project. Agent authentication comes from `secrets.env`
  (section 3.2), not from logins stored in the volume.
- Home seed: if `~/.config/agent-sandbox/home/` exists (global, trusted), its contents are copied into a newly
  created home volume/directory when it is created, for example a `~/.claude.json` with onboarding completed, agent
  settings, or a `.gitconfig`. Existing volumes never receive the seed, even if their init marker was deleted; later
  changes to the seed do not reach existing state.
- Cache presets map to per-project volumes/directories and env vars:
  - `go` → `asb-<project-id>-go-mod` at `/cache/go-mod` (`GOMODCACHE`), `asb-<project-id>-go-build` at
    `/cache/go-build` (`GOCACHE`)
  - `npm` → `asb-<project-id>-npm` at `/cache/npm` (`npm_config_cache`)
  - `pip` → `asb-<project-id>-pip` at `/cache/pip` (`PIP_CACHE_DIR`)
- On **Linux (podman)** the volumes are named runtime volumes, created on demand under the container lock and a
  per-volume lock with `podman volume create` and the labels from section 2.1. A fresh volume is owned by container
  root under keep-id, and `:U` on the main container would chown it to `--user 0:0` again, so ownership is fixed by
  a one-shot container (verified on podman 6.1):

  ```
  podman run --rm --label ... --userns=keep-id --user <uid>:<gid> --network none \
    -v <volume>:/v:U [-v <seed copy>:/seed:ro,Z] <image> sh -c \
      'set -e; [cp -R --preserve=mode,timestamps /seed/. /v/;] remove-marker-without-following-symlinks; touch /v/.agent-sandbox-volume'
  ```

  The seed is copied without `cp -a`: that would also preserve the staged copy's private `:Z` SELinux label, which
  the main container cannot read. For the seed mount, the wrapper copies the seed dir to a private temp dir first and
  mounts that copy with `:Z`, so the real config dir is never relabeled.

  The marker file matters: podman chowns a volume that is still empty to the user of the next container that mounts
  it (the main container's `--user 0:0`), which would undo `:U`. Verified on podman 6.1. Initialization is idempotent
  and recoverable: the marker is written last (after the seed copy and ownership fix), and every start checks it
  rather than treating an existing volume as initialized. On podman the marker is checked on the volume's host
  mountpoint for every runtime volume, before any helper listing or one-shot container runs and before the home
  seed is staged (a symlink or non-regular marker does not count); an initialized volume is then left alone
  entirely, and a leftover one-shot helper on it is removed by `prune containers`, not on every start. Both the seed
  and no-seed init scripts remove/replace any non-regular marker entry without
  following symlinks before creating the regular marker last: a symlink or non-directory marker is unlinked; a marker
  directory tree is repaired top-down (each real directory is made `u+rwx` with `chmod` before descending) and
  emptied/removed with `rm -f`/`rmdir`, so non-empty `0555`/`0000` directories and nested read-only directories are
  removable as the session user under `--cap-drop=all` without touching any symlink target. Only a newly created
  volume receives the home seed. A volume that already exists without the
  marker is repaired by launching the one-shot container mounted without `:U` (no recursive chown of existing user
  files) and with no seed mount, restoring only the marker; volumes initialized by earlier versions have the marker
  and keep working. The one-shot container is labelled with the volume's project labels plus
  `agent-sandbox.volume=<volume>` (section 2.1), and is launched only after force-removing any stale labelled
  init/migration helper container for that volume (in both the new and existing volume branches). A failed
  initialization removes only a volume created by this start, with non-force `volume rm`; an existing volume is kept
  and the error returned, so other sandboxes using it and its state survive. Cleanup of a failed/cancelled
  initialization and its leftover helper containers uses a non-cancelled short-timeout context, so Ctrl-C during
  first-time initialization still removes the volume this start created. Thus an interrupted init is recovered by
  the next start without manual cleanup, and `prune containers` can remove a leftover init container even if it still
  appears running.
- On **macOS (Apple container)** a named volume can be attached to only one VM at a time, which prevented concurrent
  sandboxes/worktrees of one project. Home and cache state are therefore per-project host directories under
  `<data>/volumes/<project-id>/<suffix>` (`home`, `go-mod`, `go-build`, `npm`, `pip`), bind-mounted read-write into
  every sandbox VM of that project; multiple VMs can bind the same host directory concurrently and see each other's
  writes immediately. Linux keeps its named volumes unchanged.
  - Layout and safety: `internal/volstore` validates project IDs/suffixes as single safe path components, keeps
    state only under the data dir, stores the project root in `.project` metadata (validated to hash to the project
    ID), and writes a `.<suffix>.ready` completion marker outside the sandbox-writable directory (so a session
    cannot delete readiness). Per-volume `flock`s serialize concurrent starts of the same project, and metadata
    writes are atomic. Project-directory creation is serialized by a lock in the volumes root; an existing directory
    without metadata is adopted only when empty or containing solely our own regular `.project-*` temp files (which
    are cleaned); any foreign/unknown content is refused untouched (nothing deleted). `List` and `RemoveVolume` accept
    only `config.VolumeSuffixes()` (home plus cache presets); unknown suffix directories are never listed or removed.
  - Fresh creation happens in a hidden staging directory in the project directory: the home seed is copied
    host-side preserving modes/timestamps, the marker `.agent-sandbox-volume` is written, and the staging directory is
    atomically renamed to the final name; the ready marker is written last. A directory without its ready marker is
    never treated as complete; an interrupted start removes/recreates the incomplete directory under the lock.
    Sessions run as the host uid and own/write the host directories.
  - Migration of earlier named volumes: the old `asb-<project-id>-<suffix>` named volume must carry the
    agent-sandbox managed label, the matching project ID and (when present) the matching project root; an unlabelled
    or foreign volume with that name is left untouched and the start refuses with an error. On first use, if an owned
    old volume exists, stale labelled helper containers are removed first and a labelled one-shot migration container (`container run
    --rm --cap-drop ALL --cap-add DAC_OVERRIDE --network none -v old:/from --mount
    type=bind,source=<staging>,target=/to <image> sh -c ...`) checks `/from/.agent-sandbox-volume` before copying.
    An old volume without a regular non-symlink marker (R6 semantics: uninitialized/interrupted) is not copied; it is
    removed and the directory is initialized fresh. An initialized old volume is copied preserving mode/timestamps into the staging
    directory with the marker written last; the script copies each top-level entry (`/from/* /from/.[!.]* /from/..?*`)
    rather than `/from/.` onto `/to/`, because virtiofs does not let the guest apply the source root's timestamps/mode
    to the root of a host-directory bind. Only after the copy succeeds is staging renamed into place and the ready
    marker written, and then the old named volume is removed (without `--force`; if removal fails because an old
    sandbox still uses it, the start fails, names the sandboxes that may hold it and retries removal next time so
    old/new state cannot diverge). A failed or
    interrupted copy leaves the old named volume untouched, deletes/ignores the staging directory, and retries on the
    next start; helper containers carry the project labels plus `agent-sandbox.volume=<old-volume>` and are removed
    by the next start and `prune containers`. Migration refuses with an error while any sandbox container of the
    project still exists, running or stopped: a running one could keep writing to the old volume during the copy,
    and a stopped one may still reference it, so Apple would refuse to delete it after the host directory was
    published and every later start would fail the same removal. The error names the sandboxes and the `stop`/
    `prune containers` commands that remove them.
- Home/cache state outlives containers. `status --all` lists it per project by logical name; `prune volumes` removes
  it when no sandbox of the project remains (section 2.5), along with incomplete volume dirs, staging directories,
  temporary ready markers and metadata-only project dirs whose `.project` metadata validates; `volstore.RemoveVolume`
  also cleans its suffix's staging/ready temps and retries metadata cleanup. Host-volume removal/reset/staging
  cleanup makes directories owner-writable and readable/executable (session-created `0000`, `0100`, `0111`, `0444`
  and `0555` directories, including the volume root, are repaired) through a no-follow chmod of the pinned directory
  entry before opening it (Linux pins with `O_PATH`/`fchmodat2`; Darwin pins readable directories with
  `O_RDONLY|O_DIRECTORY|O_NOFOLLOW` and `fchmod`s that descriptor, and for unreadable `0000`/`0100`/`0111`
  directories verifies the pinned-parent entry is a directory and calls `fchmodat(AT_SYMLINK_NOFOLLOW)` before
  reopening it no-follow and checking the inode is unchanged), and
  removes and lists by fd-relative no-follow operations: the volumes root and each parent directory are opened
  component-by-component from `/` with `O_NOFOLLOW` (`hostfs.OpenDirNoFollow`/`hostfs.Dir`, refusing symlinked
  ancestors as well as a symlinked final component), and every expected-entry check/removal uses the shared
  `hostfs` no-follow descriptor primitives (`StatInfo`/`Names`/`OpenRegular`, with only mutation wrappers such as
  `RemoveTree`, `RemoveTreeAt` and the chmod repair kept in `volstore`) plus `unlinkat`/recursive remove-at relative
  to those pinned descriptors (never re-resolving parent path strings); `RemoveTree`/`RemoveTreeAt` operate from a
  pinned parent descriptor plus entry name and refuse a symlink in any ancestor. A symlink at an exact expected
  volume, ready-marker or
  staging/ready-temp path is unlinked itself and its target is never followed or deleted;
  `ResetIncomplete`, `RemoveVolume`, `CleanStaging` and `ListStale` all include such symlinks, and `Complete` treats a
  symlink at the volume path or ready marker as incomplete so the next start recovers it. `RemoveStale` treats a
  planned stale entry whose project directory is already absent (`fs.ErrNotExist`, for example after a preceding
  `RemoveVolume` removed the project's last volume and metadata) as already gone after validating that its path is a
  direct child of the project directory; paths outside or mismatched, a symlinked project directory (a symlink/
  not-a-directory error) and invalid metadata while the directory exists are still refused. Unknown directories or
  invalid metadata under the host volume store are still never removed.

### 3.6 Credential profiles

A credential profile is a named set of `KEY=VALUE` variables in the host keychain that a session gets as its
environment. It is optional: `secrets.env` (section 3.2) keeps working, and a profile is the way to keep agent
credentials out of plaintext files and out of the container's configuration.

Storage (`internal/credstore`) uses `github.com/zalando/go-keyring`, which is pure Go on both hosts, so the binary
stays `CGO_ENABLED=0`:

- macOS: the login keychain through `/usr/bin/security`. A write sends `add-generic-password -U` to `security -i` on
  stdin with the secret base64-encoded, so it never appears in argv; reads use `find-generic-password -w`, listing
  parses `dump-keychain` (attributes only).
- Linux: the Secret Service `login` collection over the D-Bus session bus (gnome-keyring, KWallet), items with the
  attributes `service` and `username`. agent-sandbox refuses before calling the library unless godbus would find a
  bus without autolaunching one: `DBUS_SESSION_BUS_ADDRESS` set to anything but an `autolaunch:` address, or a
  `/run/user/<uid>/bus` socket. Otherwise the library would fail with an untyped error or run `dbus-launch`.

Each profile is one item: service `agent-sandbox`, account the profile name (`[a-z0-9][a-z0-9-]{0,30}`), secret the
JSON `{"version":1,"env":{...}}`, at most 2048 bytes (the macOS keychain limits service, account and password to about
3000 bytes, and go-keyring base64-encodes the password). go-keyring takes no context and its Secret Service prompt
wait has no deadline, so every call runs with a timeout (2 minutes, room for an unlock prompt) and honours
cancellation. Every write is read back and compared, because `security -i` may not report a failed write. Keychain
access goes only through the `credstore.Backend` interface; go-keyring's package-level mock is never used. Error
messages never contain values.

Keys follow the config `env` rules (`config.CheckEnvKey`, section 3.1): valid names, none of the reserved variables.
Values must be non-empty and contain no NUL; they may contain newlines (a process environment is not line-based).

Commands:

- `login [PROFILE] [--preset claude|opencode] [-y]` creates or replaces a profile. A `PROFILE` named like a preset implies
  it; `PROFILE` defaults to the preset's name. When stdin is a terminal it prompts for each preset variable (Enter
  skips it) and then for any other variables, reading values without echo; the mode follows stdin alone, so a
  redirected stderr sends the prompts to `/dev/tty` (and login refuses if that cannot be opened) instead of reading
  the terminal as echoed `KEY=VALUE` lines; hidden input turns echo off itself (no reader goroutine touches the
  terminal), after catching SIGINT, SIGQUIT, SIGTSTP, SIGTERM and SIGHUP, each of which aborts the login with the
  terminal restored, so Ctrl-\ or Ctrl-Z cannot exit or suspend the process with echo off. Replacing an existing
  profile needs confirmation, or `--yes`; when stdin is not a terminal it reads `KEY=VALUE` lines from stdin (blank
  lines and `#` comments skipped, no prompts) and refuses to replace an existing profile without `--yes`.
  A profile needs at least one variable.
- `logout PROFILE` removes a profile; `profiles` lists names and variable names, never values.
- Presets: `claude` asks for `CLAUDE_CODE_OAUTH_TOKEN` (from `claude setup-token` on the host) and
  `ANTHROPIC_API_KEY`; `opencode` for `OPENCODE_API_KEY`, `ANTHROPIC_API_KEY` and `OPENAI_API_KEY`. Their endpoints
  are in the default allowlist; other providers need `allow_domains`.

Delivery. A session uses `--profile NAME`, else the config's `profile`; `--profile=""` runs one without a profile.
The profile is read once per invocation, right after the approved config is loaded (the project config may name
it, so after the trust check) and before any host state is created (runtime dir, worktree, baseline, images,
container), so a missing profile or an unreachable keychain leaves nothing behind. `_init` cannot carry it: PID 1 does not start sessions, and each
session is a separate `exec` that gets only the container's environment and its own `--env` flags. So the values go
into the environment of the `podman exec` / `container exec` CLI process (`engine.Stdio.Env`), and the exec argv
names only the keys as key-only `--env KEY`, which both engines resolve from their own environment, as for `TERM`
(section 4.3). Inherited host variables of the same names are removed from that environment first
(`engine.MergeEnv`), so a host value is never forwarded instead. Values are never written to a file by
agent-sandbox, never in argv and never in the container's configuration (`inspect`), and PID 1 and the allowlist proxy
never see them. Since the profile is per session it is not part of the `agent-sandbox.config` hash (section 2.4):
editing or switching a profile takes effect in the next session, and sessions of one sandbox can use different
profiles. Order: container environment (`secrets.env`), then config `env`, then the profile, then the wrapper's own
variables (section 4.3).

## 4. Runtime

### 4.1 `podman run`

(The macOS engine's `container run` is in section 12.3; the mount plan, labels and policy hash are shared.)

```
podman run -d
  --name asb-<project-id>-<name> --label ...
  --userns=keep-id --user 0:0
  --cap-drop=all --cap-add=NET_ADMIN,SETUID,SETGID
  --security-opt no-new-privileges
  --pids-limit N --memory M --cpus C
  --hostname asb-<basename>
  --network pasta
  -v <project root | worktree>:<same path>:z           # see 4.4 / section 5 for the full mount plan
  -v <read-only overlays>...:ro
  -v <staged agent-sandbox binary>:/usr/local/bin/agent-sandbox:ro,z
  -v asb-<project-id>-home:$HOME
  -v asb-<project-id>-<cache>:/cache/...
  [--env-file ~/.config/agent-sandbox/secrets.env]  # only when the file exists
  <image> /usr/local/bin/agent-sandbox _init --network=<mode> --idle=<dur> --uid=<host uid> [--allow-cidr ...]
```

- No `--rm`: with `--rm` the container and its logs are gone before the wrapper can print why `_init` failed.
  Exited containers are removed by the wrapper (section 2.4 step 6), and by `stop`.
- Podman sorts mounts by destination, so the home volume at `$HOME` is mounted before the project and worktree
  mounts nested under it.
- `--user 0:0` with keep-id is container root, which maps to a subuid and never to host root.
- The binary mounted into the container is a copy of the running binary (`os.Executable()`, symlinks resolved),
  staged at `~/.local/share/agent-sandbox/bin/<sha256[:16]>/agent-sandbox` and mounted `:ro,z`. The copy is
  content-addressed with the binary's full sha256. The container cannot execute a `user_home_t` binary (it dies with
  SIGSEGV, verified), and
  relabeling the original in place would fail for root-owned installs such as `/usr/local/bin`. The copy is
  content-addressed, so a running sandbox keeps the binary it started with; copies of other versions older than a day
  are pruned (on macOS, directories referenced by
  any existing container's binary label are never pruned, and pruning is skipped when the container list cannot be
  read; staging and pruning are serialized under an exclusive data-dir `bin-stage.lock` held from before the
  container list through `container run` and released before exec, so a concurrent invocation cannot prune a
  staged directory another start is about to mount). It must be built with
  `CGO_ENABLED=0`: a cgo build is dynamically linked, and `syscall.AllThreadsSyscall` (used for the privilege drop)
  always fails with `ENOTSUP` in it. The host wrapper reads the running binary's build info and refuses to start a
  sandbox from a cgo build.
- SELinux stays enforcing. The project or worktree, the main `.git` in worktree mode, and extra `mounts` get `:z`
  (a one-time relabel to `container_file_t`). Read-only overlay mounts of paths already under a `:z` mount do not need
  their own relabel. Section 3.1 lists the refused mount sources.
- **Overlay ancestor locks (Apple container).** A read-only overlay mounted at a child path would move with its
  parent directory if that directory were renamed, leaving a writable host path at the protected location (for
  example `mv .claude .claude2; mkdir .claude/hooks; echo evil > .claude/hooks/pre-commit`). On Apple containers,
  `mounts.OverlayAncestors` walks the full chain of mounts covering each read-only overlay, outermost first. Each
  segment between consecutive covering mounts is governed by its outer mount: a segment governed by a writable
  host bind or host-directory-backed volume contributes its missing non-mountpoint ancestor directories (so a
  directory between two covering mounts is locked too, not only the one below the deepest cover), while a segment
  governed by a read-only cover or a runtime named volume adds nothing. Segments under the sandbox-private
  host-backed home/cache volumes are locked defensively: that stabilizes guest mount points but protects no host
  file, since those directories are the sandbox's own state. Lowering passes them as `_init --lock-ancestor=PATH`
  (section 12.3); `_init` recursively self-binds each so renaming or unlinking the parent fails with `EBUSY`.
  Linux containers run without `CAP_SYS_ADMIN` (`--cap-drop=all --cap-add=NET_ADMIN,SETUID,SETGID`), so the podman
  mount plan adds no ancestor-lock mounts; Linux runtime named-volume overlays (the home/cache volumes) exist only
  inside the session-owned volume, not as host files. Apple container applies read-only directory binds and native
  `--read-only-path` file overlays before `_init` runs; lowering passes those targets as `_init --ro-runtime=PATH`, and
  after the ancestor locks and guest binds `_init` verifies each is still present and read-only in
  `/proc/self/mountinfo` before writing ready (fail closed if it was moved away, became writable or the runtime
  silently skipped a missing path). The concurrent same-project session rename window before `_init` locks is a
  documented residual risk (section 11).

### 4.2 `_init` (PID 1)

0. On Apple container (`--hostname`, `--net-profile=vmnet`), set the hostname and, for the vmnet profile, set
   `no_new_privs` on every thread and install podman's default seccomp profile before the rest of setup (section
   12.4).
1. Create `/run/asb/ready` empty (truncating any stale copy) and keep its descriptor. An empty file means "not
   ready".
2. Gather inputs from the container's network namespace: the resolver addresses in `/etc/resolv.conf`, and the
   address and prefix length of every interface other than `lo`. Under pasta, the container gets the host's on-link
   addresses with their prefix lengths (verified: the container gets `192.168.18.0/24` as a link route), so these
   prefixes are the host's on-link LAN subnets, including global IPv6 /64s; under vmnet the network's own gateway is
   the only accepted DNS forwarder (section 12.5). Then build and apply the nftables ruleset for the network mode via
   netlink (`github.com/google/nftables`). The image does not need `nft`.
3. In allowlist mode, start the proxy child (`agent-sandbox _proxy`) as uid/gid 65533.
4. Drop privileges permanently: setgroups([]), setresgid/setresuid to 65534, clear the permitted, effective,
   inheritable and ambient capability sets on every thread, set `PR_SET_NO_NEW_PRIVS`, then verify the result in
   `/proc/self/status` and exit non-zero on any mismatch. The bounding set stays: dropping from it needs
   `CAP_SETPCAP`, which the container does not grant, and PID 1 does not exec afterwards. The agent's UID then cannot signal it, kill it,
   or change the rules. PID 1 and the proxy use different UIDs, so a compromised proxy cannot signal PID 1 either.
5. Write `ready` into `/run/asb/ready` through the descriptor from step 1. This is the last setup step: after the
   drop PID 1 cannot create files in `/run/asb`, and the container has no `CAP_CHOWN`, hence the early descriptor.
6. Supervise:
   - reap zombies (PID 1 duty);
   - every 5 s, scan `/proc`. A session is any process other than PID 1 and the proxy's process tree;
   - when no session process has existed for a continuous `idle_timeout`, exit 0. The exited container is removed by
     the wrapper's next run or by `stop`;
   - if the proxy exits, exit non-zero (fail closed rather than run without a proxy);
   - SIGTERM: exit promptly (used by `stop`).

On Apple container only (it cannot mount single files), the runtime marks in-place read-only file overlays with
`--read-only-path` and hides the internal host-volume markers with `--masked-path` before `_init` runs. `_init` also
creates missing file-bind targets no-follow,
ensures each `--lock-ancestor` directory exists and recursively self-binds it, applies the read-write file binds
(`--bind-from`) and detaches their shared parent directories (`--detach`, verifying they are gone), and applies the
staged read-only file binds (`--ro-bind-from=SRC:DST`) before the privilege drop; after the locks and binds it
verifies each staged read-only target and every expected runtime read-only path target (`--ro-runtime=PATH`,
including read-only directory mounts, deny-list directory overlays and `--read-only-path` files) is present and `ro`
in `/proc/self/mountinfo`. The runtime skips missing `--read-only-path` targets silently, so this verification is
fail-closed: any missing, writable or still-mounted target fails closed before ready (section 12.4).

If any of steps 1 to 4 fails, exit non-zero before writing `ready`. **Never run unfiltered.**

The wrapper waits for ready by polling the staged binary's hidden `_ready` subcommand (`podman exec --user
65534:65534 --workdir / <c> /usr/local/bin/agent-sandbox _ready`; on macOS `container exec --uid 65534 --gid 65534
--workdir / <c> /opt/agent-sandbox/bin/agent-sandbox _ready`), which exits 0 once `/run/asb/ready` is a non-empty
regular file (non-empty, not just present), 1 while it is missing or empty and 2 when it cannot be checked, for up
to 10 s. The probe runs as nobody and by absolute path, never a PATH-resolved program as the container's root: root
keeps the sandbox's added capabilities (on macOS with neither seccomp nor no_new_privs), and a configured mount on
root's PATH (`/usr/local/sbin`, `/usr/bin`, ...) could otherwise plant a `test` it would run, on every start and every
reuse of a running sandbox. The binary's destination is reserved, so no mount can replace it. `/run/asb` is made
searchable for the probe (0755 whatever the umask; a non-directory is refused). Exit 2 is final, not retried: a
freshly started container fails at once, and a reused running sandbox returns the error and is kept. For a freshly
started container, on timeout or if it exits first, the wrapper prints the engine logs, then stops and removes the
container.
The probe runs through the engine's `Output` (not the interactive `Stream`), and the CLI wires SIGINT/SIGTERM of
the main run command into a cancellable context, so Ctrl-C during startup ends the wait: a cancelled context is
returned as the error, never read as "not ready yet" or "the container is gone". A second signal during startup
restores the default disposition and terminates the process. The session's own exec is not cancellable (`Sandbox.Exec`
passes a context without cancellation to the engine's `Stream`) and the CLI stops treating signals as fatal while it
runs (`RunOptions.OnSession`): the wrapper keeps receiving SIGINT/SIGTERM, so no number of signals kills it. The
first one still cancels the run context, which only a startup that follows the session (the idle-race retry)
observes; that retry calls `RunOptions.OnRetry` and re-arms the startup handling (first signal cancels, second
terminates). The session handles its own signals (`Stream` forwards SIGTERM/SIGHUP; Ctrl-C reaches it through the
terminal), and the wrapper is not re-armed after the session: when the session command ran, the post-session scan
(section 7) runs to the end (bounded by the 15 s engine inspect and state-lock wait), and the wrapper exits after
it. A session that never started (a cancelled context before its exec, or a failed idle-race restart) leaves
nothing to scan for. Other user subcommands (`trust`, `prune`, `build`, ...) and the hidden internal commands keep
the default signal disposition: `_init` has its own signal loop, `_proxy` must keep the default SIGTERM disposition
so it dies and `_init` notices via SIGCHLD, `_session` execs, and `_sessions`/`_ready` are short probes. Every
non-context error while waiting for a freshly started container (probe error, running-check error, exit or timeout)
removes the container and staged copies using a non-cancelled context. A reused running sandbox is left alone on
error; on ready timeout it is removed only when `SessionCount` succeeds and returns 0, while active sessions or an
unreadable session count keep it and return the timeout error.

### 4.3 Sessions

```
podman exec [-it] --user <uid>:<gid> --workdir <mapped cwd>
  --env TERM --env COLORTERM --env LANG --env ZELLIJ
  --env DISABLE_TELEMETRY=1 --env CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1
  --env <config env, sorted by key>
  --env <credential profile keys, sorted, key-only: values come from the exec CLI's environment, section 3.6>
  --env <cache env> [--env GIT_CONFIG_COUNT=... in worktree mode] [--env HTTP(S)_PROXY/NO_PROXY in allowlist mode]
  <container> <cmd...>
```

On macOS the same `--env` entries are passed to
`container exec -i [-t] --uid U --gid G --workdir W <env> <container> /opt/agent-sandbox/bin/agent-sandbox _session
--uid U --gid G -- <cmd...>`; `HOME=<raw $HOME>` and the `GIT_CONFIG` `safe.directory=*` entries are appended to
the session env there (section 12.3). `ZELLIJ` is passed so agents detect the multiplexer (Claude Code avoids DECSTBM
scroll regions under zellij); it is a bare marker, the zellij socket is not mounted. Secret values are not part of
exec argv: `secrets.env` reaches the container environment at container start via `--env-file` (section 3.2), and a
credential profile's values reach only its session through the exec CLI's environment, with key-only `--env KEY` in
argv (section 3.6).

Exec'd processes run as the host UID with no capabilities. `no-new-privileges` blocks setuid binaries and `sudo`.
Wrapper-set env (`GIT_CONFIG_*`, cache vars, allowlist proxy) is passed after config `env` and the profile keys, and
validation refuses those keys in config `env` and profiles (section 3.1); pass-through names and the anti-telemetry
defaults are emitted before config `env` and are not reserved by validation. Profile keys come after config `env`,
so a profile wins over it.

On macOS, where the runtime has no `no-new-privileges` option and no user namespace, every session is started as
`agent-sandbox _session --uid U --gid G -- CMD`: the wrapper passes the requested identities explicitly, and the shim
sets `PR_SET_NO_NEW_PRIVS` on every thread (AllThreadsSyscall), installs the same seccomp filter with
`SECCOMP_FILTER_FLAG_TSYNC` on every thread, checks `/proc/self/status` (all four Uid fields equal the requested
non-root uid, all four Gid fields equal the requested non-zero gid, no supplementary group other than that gid,
CapInh/CapPrm/CapEff/CapAmb == 0, NoNewPrivs == 1, Seccomp == 2) and only then execs CMD, exiting 126 on any mismatch;
requested uid/gid 0 is refused. The ready poll (`_ready`, run as nobody) and `_sessions` are short wrapper commands
running the staged binary and skip the shim.

### 4.4 Network modes

All modes use `--network pasta` on Linux. On macOS each sandbox has its own Apple `container` network, so sandboxes
cannot reach each other in any mode, as with pasta (section 12.5); restriction is still enforced by nftables in the
guest, in the `output` hook. The only difference is DNS: the `vmnet` profile accepts udp/tcp 53 to the network's
gateway (passed by the host) and nothing else on it, and requires the gateway in `/etc/resolv.conf` (fail closed). The
private-range, on-link and host-address rejects are the same.

- **open:** no rules. On Linux the host is reachable through `host.containers.internal`; on macOS the sandbox
  network's gateway (`x.y.z.1`) is the Mac, and the LAN is reachable (section 11).
- **restricted (default):** the *private set* is 0.0.0.0/8, 127.0.0.0/8 (except via `lo`), 10.0.0.0/8,
  172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 169.254.0.0/16, 224.0.0.0/4, 255.255.255.255, `::1` (except `lo`),
  `fc00::/7`, `fe80::/10`, `ff00::/8`, `::ffff:0:0/96`, `64:ff9b::/96`, `64:ff9b:1::/48`, **plus the on-link prefix
  of every non-`lo` interface** (from `_init` step 1; prefixes already inside the fixed ranges are skipped). The
  interface prefixes cover LAN hosts with public IPv4 or global IPv6 addresses, and the host's other global addresses
  on the same subnet, none of which the fixed ranges catch. **Plus the host's own addresses:** pasta copies only one
  host interface into the container, but it connects on the container's behalf from the host, so a public address
  the host has on another interface (a second NIC, an alias, a VPN) would reach host services bound to it, and its
  subnet would reach that LAN. The wrapper therefore reads the host's non-loopback interface addresses (pure Go,
  `net.Interfaces`) and passes each as `_init --host-addr=<addr>/<bits>`. `_init` rejects the address and, unless the
  prefix is wider than /16 (IPv4) or /32 (IPv6), its whole prefix. Host addresses are left out of the
  `agent-sandbox.config` hash (section 2.4): they change too often, for example temporary IPv6 addresses. An address
  the host gains after the sandbox started is not blocked until the sandbox restarts (section 11). Rules, in order:
  1. accept `oifname "lo"`;
  2. accept ICMPv6 neighbor discovery (router solicit, neighbor solicit, neighbor advert). Rejecting `ff00::/8` and
     `fe80::/10` would otherwise break IPv6 entirely; these messages cannot carry data to the LAN, and pasta answers
     them itself;
  3. accept DNS (udp/tcp 53) to the profile's forwarding address only: under pasta the link-local
     (169.254.0.0/16) nameserver(s) in `/etc/resolv.conf`; under vmnet only the sandbox network's gateway passed as
     `--vmnet-gateway` and present in `/etc/resolv.conf`. Other nameservers listed there (for example the LAN
     router) are not accepted. If the expected nameserver is missing, `_init` fails;
  4. accept `allow_cidrs`;
  5. reject the private set, the on-link prefixes and the host addresses with ICMP admin-prohibited
     (`reject with icmpx admin-prohibited`). Reject, not drop: a drop in the output hook leaves `connect()` hanging
     until the TCP timeout (verified), so every blocked connection would stall the agent; reject fails it at once
     with "No route to host";
  6. accept everything else (chain policy).

  `host.containers.internal`, the pasta/vmnet gateway and the LAN are therefore unreachable unless listed in
  `allow_cidrs`. `_init` prints the applied ruleset to the container logs (`podman logs`/`container logs`).
- **allowlist:** one container, no sidecar:
  - the proxy runs as uid 65533 on `127.0.0.1:3128`;
  - rules: accept `lo` and ICMPv6 neighbor discovery for everyone; for `meta skuid 65533` (the proxy, including its
    DNS) apply the restricted rules above and then accept, so an allowed domain that resolves to a private or on-link
    address (DNS rebinding, a broad wildcard) still cannot reach the host or LAN; reject everything else. Sessions
    therefore reach only loopback, where the proxy listens: they cannot resolve names or connect anywhere directly;
  - sessions get `HTTP_PROXY`, `HTTPS_PROXY`, `http_proxy`, `https_proxy` set to `http://127.0.0.1:3128`, and
    `NO_PROXY`/`no_proxy=localhost,127.0.0.1`;
  - the proxy is an HTTP CONNECT proxy (plain HTTP absolute-URI requests are also forwarded, minus hop-by-hop
    headers). It matches the target host against `allow_domains` plus the built-in defaults: exact match
    (case-insensitive, trailing dot ignored), or `*.suffix`, which matches subdomains only, not `suffix` itself. Other
    hosts get 403, failed upstream connections 502; denials are logged to the container logs (`podman logs` on Linux,
    `container logs` on macOS). There is no TLS
    interception. Connections to IP literals are denied unless the IP is in `allow_cidrs`;
  - `_init` starts the proxy as uid/gid 65533 with no supplementary groups and no capabilities (it execs as a
    non-root uid with no ambient set, under no_new_privs), waits up to 5 s for it to listen, and exits non-zero if
    the proxy ever exits, so the sandbox never runs without it. The proxy is not counted as a session. `_proxy`
    refuses to run as root;
  - tools that ignore the proxy fail closed, by design.

## 5. Git modes

### 5.1 `git = "ro"` (default)

- The project root is mounted read-write. `<root>/.git` is overlaid read-only (whether it is a directory or a file).
- The agent edits files. The user stages and commits on the host.

### 5.2 Built-in read-only deny-list (both modes)

These are overlaid read-only inside the mounted tree (project root or worktree) when they exist:

```
.agent-sandbox/
.git                      (ro mode; in worktree mode the .git *file*)
.claude/settings.json
.claude/settings.local.json
.claude/hooks/
.mcp.json
.opencode/
.codex/
.pi/
.envrc
.vscode/
.idea/
.husky/
.pre-commit-config.yaml
lefthook.yml
.lefthook.yml
mise.toml
.mise.toml
.nvim.lua
.exrc
<core.hooksPath>          (if set in <root>/.git/config and it points inside the mounted tree)
<git config includes>     (include.path / includeIf.*.path targets inside the mounted tree)
```

The added entries are files the host runs without the user deliberately running project code: hook frameworks run on
the host commit (which in `ro` mode is where commits happen), and `mise`/editors evaluate them on `cd` or open.
`core.hooksPath` is read by parsing git config in Go, never by running `git`: `/etc/gitconfig`, the global configs
(`$XDG_CONFIG_HOME/git/config`, `~/.gitconfig`) and the repository's own (through a `.git` file's `gitdir:` and
`commondir` when `.git` is a file), following `include.path` and `includeIf.*.path` unconditionally. Every
`core.hooksPath` value from any level that resolves inside the project is added (relative values resolve against the
project root, as git does), not just the effective one: over-approximating is the safe side. In-tree names starting
with `..` such as `..hooks` or `..inc.conf` are inside the root, not parent escapes, and are protected too. A configured hooks
directory that does not exist yet is created empty on the host, so it can be overlaid: host git runs whatever would
appear there. Every `include.path` and `includeIf.*.path` target from any level that resolves inside the project
is added as well, unless an entry covers it (an existing one, or a missing one that creating the target
materializes): host git reads those files, so a writable one could set `core.fsmonitor`, `core.pager` or an alias
that runs on the host. A missing include target is created empty for the same reason, including one under a missing
deny-list entry: creating it also creates that entry, whose overlay then covers the include (which is therefore not
mounted a second time). Every include target, covered or not, is subject to the symlink rule, since the overlay of
a covering entry would follow a symlink beneath it. A relative include in an included file resolves against that
file's path as written, up to its last slash, as git does.

A deny-list path reached through a symlink (the path itself or a parent) is refused and the sandbox does not start:
each path component is checked with `Lstat` relative to the canonical root. A bind mount follows symlinks, so
overlaying `.envrc -> ~/.ssh/id_ed25519` would expose the target inside the sandbox, and the symlink itself could
not be protected. On Apple containers, ancestor directories of nested overlays below a writable host-bind root or
host-directory-backed volume are mountpoints (`_init --lock-ancestor`; spec 4.1, 12.3, 12.4), so a session cannot
rename or unlink the parent directory to move the read-only overlay (native `--read-only-path` file overlay or
read-only directory mount) away and create a new writable file at the protected host path. Linux drops `CAP_SYS_ADMIN` and the podman plan adds no ancestor-lock mounts; Linux runtime
named-volume overlays live only inside the session-owned volume, not host files.

`readonly` from the config extends the list. Paths that do not exist are skipped. This is a known gap: the agent can
create them, and newly created files are not protected. The post-session scan (section 7) reports any deny-list path
that exists but was not overlaid, and also reports an in-tree deny-list path whose intermediate component is a
symlink (host tools follow it) without hashing the target, so creation or a symlinked parent is at least detected.
Document the gap in the README.

### 5.3 `git = "worktree"`

**Creation** (on the host, the first time `-n NAME` starts in worktree mode):

0. Refuse worktree mode if `<root>/.git/config` sets `extensions.refStorage=reftable` (parsed in Go). With reftable,
   refs live in `.git/reftable/` and the per-path openings below cannot confine the agent to `asb/*`.
1. `git -C <root> worktree add <dir>/<name> -b asb/<name> HEAD`, run hardened (section 5.4). `<dir>` is
   `<data>/worktrees/<project-id>`, where `<data>` is `~/.local/share/agent-sandbox`, except when `<data>` is on a
   case-insensitive volume and `<root>` is not (macOS, section 12.6): then a worktree in `<data>` would fail the case
   gate, and `<dir>` is `<mount point of root's volume>/.agent-sandbox-worktrees/<project-id>`, on the project's own
   volume. That folder is then a protected directory like `<data>` for every project on the volume, whether it exists
   yet or not: no project root may overlap it, so a project at the root of such a volume is refused in any git mode
   (it would contain other projects' worktrees), and a symlink in its place is refused. A worktree made in
   `<data>` before that rule is not moved: running it is refused with how to remove and recreate it regardless of
   `allow_case_insensitive_fs`, and `worktree list` and `worktree rm` look in both places. If branch `asb/<name>` already exists, check it out instead
   of creating it.
2. Copy each `worktree_copy` entry from `<root>` into the worktree. Skip missing entries with a warning, and never
   follow symlinks out of the root. The destination side gets the same rule: an existing `asb/<name>` branch may hold
   symlinks the agent committed, so an entry whose destination is or lies under a symlink in the checkout is refused
   with a warning, and all writes go through an `os.Root` at the worktree.
3. If the main config has `extensions.worktreeConfig=true`, create an empty `.git/worktrees/<name>/config.worktree`
   so it can be overlaid read-only.

Worktree mode needs the main checkout: `<root>/.git` must be a directory. Creation runs under a per-sandbox lock so
parallel invocations do not race on `git worktree add`. The admin dir is taken from the worktree's `.git` file and
must lie directly under `<root>/.git/worktrees/`. `commondir` and `gitdir` must exist as regular non-symlink files,
and `config.worktree` (when present or created) must be a regular non-symlink file; `config.worktree` is created with
`O_CREATE|O_EXCL|O_NOFOLLOW`. A symlink or other file type is refused before it can become a mount source.

If the worktree directory exists but git does not know it, or the reverse: error, suggest `git worktree prune`, and
never delete anything.

**Mounts.** The worktree is mounted at its real host path. Only `<root>/.git` is mounted from the main checkout, at
its real host path; the main checkout's files are not mounted. `.git` is **read-only by default, with narrow
writable openings**:

| Path (under `<root>/.git` unless noted)                           | Mode | Reason                                                |
|-------------------------------------------------------------------|------|-------------------------------------------------------|
| `.git/`                                                           | ro   | base layer; unknown/future paths stay protected       |
| `objects/`                                                        | rw   | new loose objects from commits                        |
| `objects/pack/`, `objects/info/`                                  | ro   | history untouchable; blocks `alternates` injection    |
| `refs/heads/asb/`, `logs/refs/heads/asb/`                         | rw   | the agent can move only `asb/*` branches              |
| `worktrees/<name>/`                                               | rw   | HEAD, index, per-worktree refs, ORIG_HEAD, logs       |
| `worktrees/<name>/commondir`, `worktrees/<name>/gitdir`           | ro   | stops redirecting host git run inside the worktree    |
| `worktrees/<name>/config.worktree` (if created)                   | ro   | config injection                                      |
| `<worktree>/.git` (file)                                          | ro   | stops redirecting host git run inside the worktree    |

Before mounting, create on the host any of `refs/heads/asb/`, `logs/refs/heads/asb/`, `objects/pack/` and
`objects/info/` that are missing. A read-only overlay can only be mounted on a path that exists; without
`objects/info/`, the agent could create `objects/info/alternates` through the writable `objects/`. Mount order
matters: the ro base first, then the more specific mounts.

Session env sets, through `GIT_CONFIG_COUNT`/`GIT_CONFIG_KEY_n`/`GIT_CONFIG_VALUE_n`: `gc.auto=0`,
`maintenance.auto=0`, `user.name=agent-sandbox (<name>)` and `user.email=agent-sandbox@localhost` (overridable with
`git_user_name` / `git_user_email`). These are conveniences, not security: the agent can unset them.

The mount plans of `ro` and `worktree` mode differ, so a running sandbox whose `git-mode` label differs from the
config is not used: the run fails and asks to stop the sandbox first.

**Works:** commit, amend, rebase, reset, branching under `asb/`, and log/diff/blame over all history.

**Fails cleanly:** `git stash` (shared `refs/stash`), tags, branches outside `asb/`, submodule operations, repack/gc.

**Residual risk** (document it): the agent can overwrite or delete loose objects the host has not packed yet. A
`--gc` flag runs `git gc` on the host before starting, which shrinks this window to zero.

**Review:** branch `asb/<name>` is visible on the host immediately, and `git worktree list` shows the worktree.

**Lifecycle:** the worktree outlives the container, and restarting `-n NAME` resumes on it.

- `worktree list`: name, branch, commits ahead of host `HEAD`, dirty flag, whether a container is running,
  and the worktree path (`<data>/worktrees/<project-id>`, or `<mount point>/.agent-sandbox-worktrees/<project-id>` on
  the project's volume when the data dir is on a case-insensitive volume and the project root is not, section 5.3).
- `worktree rm NAME`: refuses if the container is running or the worktree is dirty unless `--force`. Runs
  `git worktree remove`. Keeps branch `asb/<name>` unless `--delete-branch`.

Not in v1: syncing new host commits into an existing worktree.

### 5.4 Running host `git`

Every host `git` invocation (worktree add/list/remove, the ahead count, the dirty check, `--gc`) goes through one
helper that strips inherited `GIT_*` variables, sets `GIT_CONFIG_NOSYSTEM=1`, `GIT_TERMINAL_PROMPT=0` and passes
`-c core.hooksPath=/dev/null -c core.fsmonitor=false`. The dirty check in particular runs inside a worktree the agent
controls.

## 6. Failure handling

Fail closed, and never fall back to less isolation.

| Situation                                   | Behavior                                                                        |
|---------------------------------------------|---------------------------------------------------------------------------------|
| podman missing or < 5.0                     | hard error with the detected version                                            |
| Apple `container` missing/< 1.8/system stopped | hard error; `container system start` hint when the service is down            |
| config invalid / unknown key                | error naming file, key, reason                                                  |
| mount source refused / reserved env key     | error naming the entry and the rule it hit                                      |
| trust not approved                          | exit 1 with diff (TTY) or `run 'agent-sandbox trust'`                          |
| secrets.env has the wrong mode/type         | refuse with chmod hint / not a regular file                                     |
| profile missing / keychain unreachable      | refuse right after the trust check, before any host state is created; `agent-sandbox login NAME` / Secret Service or unlock hint |
| keychain write not read back identically    | `login` fails; nothing reported as saved                                        |
| image build fails                           | stream output, exit non-zero, running container untouched; Apple builder wedge names `container builder delete` |
| `_init` cannot apply nftables               | init exits non-zero; wrapper prints logs + `modprobe nf_tables` hint, removes container |
| no expected nameserver in resolv.conf       | init exits non-zero (same handling as above)                                    |
| proxy exits (allowlist)                     | init exits non-zero; sessions die; next run prints logs and starts fresh        |
| ready not seen within 10 s                  | print logs, stop and remove container (reused idle sandbox only if no sessions), exit non-zero |
| worktree mode on a reftable repo            | error explaining why; suggest `ro` mode                                         |
| container vanished before exec              | podman: one retry of ensure-running + exec under the lock; Apple: error, run again (section 12.3) |
| worktree dir/registration mismatch          | error, suggest `git worktree prune`, delete nothing                             |
| prune: runtime refuses a removal (in use)   | report it, remove the rest, exit non-zero                                       |
| post-session scan finds paths               | loud warning with paths; `--strict` refuses the next start                      |

## 7. Post-session scan

An agent can create `some/dir/.git/` with a hostile `config` (`core.fsmonitor`) or hooks. The host shell prompt
(fish runs `git` on `cd`) or the user would then run it on the host. It can likewise create a deny-list path that did
not exist when the container started (section 5.2), such as `.envrc` or `.pre-commit-config.yaml`, which is then not
protected.

- After every session exits, walk the mounted tree (project root or worktree) on the host and report:
  - every `.git` entry other than the expected top-level one. If the project had no `.git` at container start
    (root fell back to `$PWD`), a top-level `.git` is reported too. A top-level `.GIT` is the expected repository
    only when the filesystem really maps it to `.git` (both spellings resolve to the same no-follow directory entry,
    as on a case-insensitive volume); a sole `.GIT` on a case-sensitive volume, even with the case-insensitive
    opt-in, and a `.GIT` beside a distinct `.git` are reported. Exception: a `.git` *file* whose
    `gitdir:` points inside the protected top-level git dir (submodules, worktrees) is not reported, since what it
    points to is read-only for the agent; otherwise every repo with submodules would warn after every session;
  - every deny-list path (built-in, `core.hooksPath`, `readonly`) that exists but is not overlaid in the running
    container. The overlaid set comes from the engine's inspect of the container (this run's mount plan if it is
    gone or the inspect times out after 15 s).
    With `allow_case_insensitive_fs`, deny-list components and nested `.GIT` entries are matched case-insensitively
    and every matching case-folded sibling path is checked, not just the preferred spelling: on a case-sensitive
    volume a distinct `.ENVRC` beside `.envrc` is reported. An overlay covers a folded path only when both spellings
    exist and refer to the same file (same device/inode, as on a case-insensitive volume); a missing overlay key does
    not cover a distinct folded sibling on a case-sensitive filesystem.
  - every directory the walk cannot read, since it could hide a nested `.git`.
- The walk uses `lstat` and never follows symlinks. Deny-list existence checks, case-folded sibling discovery and
  protected-file snapshots walk component-by-component with fd-relative no-follow opens from the pinned tree root,
  enumerating and descending through pinned directory descriptors, comparing top-level `.git`/`.GIT` and overlays by
  no-follow device/inode identity, refusing to hash through any symlink parent component and hashing the same opened
  descriptor they stat; non-regular entries (including Unix-domain sockets) are skipped rather than failing the
  snapshot; these shared no-follow primitives live in `internal/hostfs`. The no-follow stat distinguishes an
  intermediate symlink component without following it: `Scan` reports the in-tree deny path (the exact configured
  spelling and every case-folded candidate discovered through the symlink component's name) with a finding that the
  deny-list path is reached through a symlink because host tools follow it, while `Snapshot` still skips
  hashing/following the target. It does not descend into the top-level `.git`, and skips `node_modules` and `vendor`.
- Record the findings in `~/.local/share/agent-sandbox/state/<project-id>/findings` (path and reason per line).
  Findings are cumulative: recorded ones stay while their path exists, because a planted `.envrc` is overlaid
  read-only in the next sandbox and would no longer be reported, yet the host would still run it. The user clears
  them by deleting the paths or the state file.
- Print a warning listing the paths and advising the user to inspect or delete them before `cd`-ing there,
  committing, or opening the project in an editor. If the state lock cannot be taken, the current findings are still
  printed as a warning (never silently dropped).
- With `--strict`, or `strict = true` in config, refuse to start while that state file lists paths that still exist.
- A clean session replaces its own tree's baseline even when the project findings file records findings for another
  tree. Protected-file snapshots/comparisons and baseline updates happen under the project state lock; a clean
  session reloads the baseline under that lock and preserves a concurrent session's `Findings=true` marker instead
  of overwriting it. Baseline loading detects the current object form first, rejects malformed shapes such as
  `{"files":null}`, and accepts a legacy plain map only when every key is an absolute path.

## 8. Code layout

```
cmd/agent-sandbox/main.go
internal/app         # command wiring, run flow, platform host files (host_darwin/host_other), signal context
internal/project     # root discovery, IDs, cwd mapping, project root/hostname checks
internal/config      # TOML load/merge/validate, defaults (incl. allow_domains), mount validation
internal/trust       # hash, snapshot, diff, prompt
internal/credstore   # credential profiles in the host keychain (go-keyring), presets, timeouts (3.6)
internal/image       # base (go:embed Containerfile per base) + project build, hashing, pruning
internal/engine      # Engine interface, shared types, CLI runner, staged copies
internal/podman      # podman implementation: thin CLI wrapper, --format json
internal/applecontainer # Apple container implementation, run lowering, goldens, networks
internal/selfbin     # stages the guest binary (Linux: the running binary; macOS: embedded linux/arm64)
internal/labels      # the labels on containers, volumes, networks and images (section 2.1)
internal/volstore    # host-directory-backed per-project volume layout, metadata, migration copy helpers (3.5, 12.3)
internal/prune       # prune plan from a listing (pure)
internal/mounts      # mount plan per git mode and deny-list (security-critical, pure functions)
internal/worktree    # git worktree add/list/rm, worktree_copy, placement on case-sensitive volumes
internal/sandbox     # ensure-running, flock, exec, ready wait, stale detection, host volumes
internal/initd       # _init: nftables, guest binds and locks, privilege drop, supervisor, reaper;
                     # _session no-new-privileges shim, _sessions session count, _ready readiness probe
internal/seccomp     # podman's default seccomp profile, embedded unmodified (Apple container)
internal/proxy       # _proxy: CONNECT allowlist proxy
internal/scan        # post-session scan (nested .git, unprotected deny-list paths), protected-file baselines + state
internal/hostgit     # hardened host git runner, .git/config parser (hooksPath, includes, refStorage, worktreeConfig)
internal/fspath      # path containment, canonicalization and Darwin case/firmlink probing (security-critical)
internal/hostfs      # Darwin case probing, mount points, local mount points, shared fd-relative
                     # no-follow host walker (leaf)
```

- Build: on Linux `CGO_ENABLED=0 go build -o dist/agent-sandbox ./cmd/agent-sandbox`. On macOS use
  `make build`: it first cross-builds the linux/arm64 guest binary and embeds it (`-tags asb_embed`), since the host
  binary alone cannot start a sandbox. `make install` does the same for `go install`.
- `internal/mounts` and the nftables ruleset builder in `internal/initd` must be pure. They take inputs and return a
  plan or ruleset struct, so golden tests can cover them without podman. Host platform probes and shared fd-relative
  no-follow helpers live in `internal/hostfs`.

## 9. Testing

**Unit tests** (`go test ./...`):

- project root discovery (a `.git` dir, a `.git` file, none), ID hashing, cwd mapping;
- config merging, validation and mount-source refusal (including symlink tricks, ancestors of the project root and
  data dir, `$XDG_RUNTIME_DIR`, rw dotfiles under `$HOME`), reserved `env` keys and env-name validation, secrets file
  mode/type checks, the `profile` key, cpus whole-number refusal on macOS, and on macOS case/firmlink path aliases;
- credential profiles (section 3.6): name/env validation, record round-trip and read-back verification through an
  in-memory `credstore.Backend`, listing without values, call timeouts and cancellation, the size limit, the D-Bus and
  `security` availability checks, the login flows (presets, replace confirmation, stdin lines), `engine.MergeEnv`, and
  that profile values reach only `Stdio.Env` while the exec argv names only the keys;
- `.git/config` parsing: `core.hooksPath` (relative, absolute, via `[include]`, symlinked/`..` path handling), include
  targets inside the project, `extensions.refStorage`;
- trust hashing (order, mode and content sensitivity) and the snapshot diff;
- mount plans: golden files of the full `podman run` argv for ro and worktree mode, allowlist `_init` argv and
  host-directory volume mounts on Apple; Apple lowering goldens for `run-ro`, `run-worktree`, `init-binds` and
  `exec-tty`;
- nftables rulesets: golden per mode (including the vmnet profile), `allow_cidrs`, on-link prefixes (IPv4 and global
  IPv6), resolver selection from a `resolv.conf` with both link-local and LAN nameservers and the vmnet gateway-only
  DNS rule;
- proxy host matching (exact, wildcard, IP literal, CONNECT parsing, plain HTTP);
- idle detection against a fake `/proc` tree;
- post-session scan against a fake tree: nested `.git`, missing top-level `.git`, new deny-list paths, symlink loops;
- prune plans: scopes, running containers, volumes held by containers, images in use, base images only with
  `--base`, foreign images, unknown roots, worktrees kept; replanning after confirmation.

**Integration tests** (`//go:build integration`, real runtime, run with `go test -tags integration ./test/...`):
each escape attempt must fail. The podman suite is `integration && linux`; the Apple container suite
(`test/apple_test.go`) is `integration && darwin` and covers: first session, hostname parity, seccomp parity, exit
code passthrough and NoNewPrivs; privilege escalation (setuid/setgid, user namespace cannot undo read-only overlays,
kill PID 1) and nft flush denied; the case gate, a case-sensitive APFS volume, the opt-in findings and per-worktree
baselines; restricted/allowlist/open against the Mac's LAN, another sandbox and DNS, including direct proxy-bypass
attempts in allowlist mode; idle timeout, parallel invocations, session count/stop, prune; worktree commits and
protected refs, case-sensitive-volume worktree placement and old-worktree refusal; read-only and read-write file
mounts, nested file mount, file-mount survival across idle restart and cleanup, symlinked mount destination refusal;
caches, home seed, project Containerfile, volume migration, and two concurrent sandboxes of one project sharing
home/cache state, plus the case-sensitive APFS opt-in `.ENVRC`/`.GIT` siblings and baseline behaviour, parent-rename
refusals for deny-list/config/home overlays, and host-volume recovery/prune/cleanup through the CLI. Linux behaviour
is additionally covered by the Linux goldens and unit tests when no Linux box is available.

- credential profiles (`TestProfileEnv`, `TestAppleProfileEnv`; skipped without a reachable keychain): the value
  round-trips exactly into a `--profile` session, a host variable of the same name is not forwarded instead, a session
  without the profile lacks it, `inspect` does not contain it, an edited profile applies to the next session without
  `--replace`, a missing profile fails before start, and on Linux podman's state database and container userdata no
  longer hold it after the session;
- `curl` to the host LAN IP, `host.containers.internal`, the pasta gateway, and a LAN resolver on port 53
  (restricted mode); DNS through pasta's resolver still works;
- `curl https://example.com` (allowlist mode), while an allowed domain succeeds; an allowed test domain that
  resolves to a private address is refused even through the proxy;
- the session user can write its home volume; two projects get different home volumes, and a file written to `$HOME`
  in one is absent in the other; a home seed is copied into a new volume;
- `nft flush ruleset`, `kill 1`, `kill -9 <proxy pid>` as the session user;
- write to `.git/hooks/x`, `.git/config`, `.claude/settings.json`, `.agent-sandbox/config.toml`;
- worktree mode: update `refs/heads/main`, write `objects/info/alternates` (in a repo that had no `objects/info/`
  before), edit `worktrees/<name>/commondir`, edit the worktree `.git` file; a commit on `asb/<name>` succeeds and is
  visible on the host; a reftable repo is refused;
- an `_init` failure leaves logs that the wrapper prints;
- `sudo` and setuid binaries do not raise privileges;
- the idle timeout removes the container; 5 parallel invocations produce exactly one container;
- a nested `.git` and a new `.envrc` created in a session are reported after the session ends;
- `prune` keeps a running sandbox, its volumes and its image unless forced, never removes an unlabelled volume
  named like the project's, and `--orphaned --dry-run` lists a deleted project but not a live one.

## 10. Suggested implementation order

1. `project`, `config`, `podman` wrapper, and a minimal `sandbox` path: open network, ro git mode, base image only,
   per-project volumes with the ownership fix, no init (`sleep infinity`), exec works end to end.
2. `initd`: privilege drop, idle supervisor, ready file. Switch the container entrypoint to `_init`.
3. Restricted network ruleset, then golden tests and integration escape tests.
4. `trust`, project images, image hashing and pruning, stale detection.
5. Deny-list overlays (including `core.hooksPath`) and the post-session scan.
6. Worktree mode.
7. Allowlist mode: proxy plus ruleset.
8. `status`, `stop`, `worktree list/rm`, `init` scaffolding, README with residual risks (section 11).
9. Apple container engine: client, seccomp/_session, vmnet networks, guest binds/locks, host-directory volumes,
   worktree mode, single-file mounts and release artifacts (section 12).

## 11. Residual risks

The README states these plainly:

- Kernel and runtime escapes are out of scope (section 1).
- The agent can read the tokens in `secrets.env`. In `open` and `restricted` modes it can send them anywhere. They are
  shared by all projects, so a leaked token is a leak for all of them. On both engines the values are part of the
  sandbox container's environment, visible on the host through `podman inspect`/`container inspect` as the user.
- Credential profiles (section 3.6): the agent can read the values of its session's profile and, in `open` and
  `restricted` modes, send them anywhere. Key names (never values) appear in the host exec argv. The values are in the
  environment of the host `podman exec` / `container exec` process while the session runs (readable by the user and
  root), and same-uid sessions of the sandbox can read a session's `/proc/<pid>/environ`. On Linux, podman may record
  an exec session's configuration, including its environment, in its state under `~/.local/share/containers` while
  the session runs. The keychain items are readable without a prompt by any process of the user: on macOS they are
  created through `/usr/bin/security` and trust it, and on Linux the `login` collection is unlocked for the desktop
  session.
- `allowlist` reduces exfiltration but does not stop it: the agent can send data through an allowed API, for example
  with an attacker's API key.
- `open` mode can reach the host through `host.containers.internal` (Linux) or the sandbox network's gateway
  (`x.y.z.1`, macOS), and the LAN.
- `restricted` and `allowlist` block the host's addresses as of sandbox start. An address the host gains later (a VPN
  coming up, another network) is reachable from a running sandbox until it is restarted.
- Deny-list paths that did not exist at container start are not protected; the post-session scan only detects them.
- An approved project Containerfile runs its `RUN` steps on the host with podman's default (unrestricted) build
  network (on macOS, in Apple's BuildKit builder VM on the `default` network). The trust prompt says so; review it
  like any script you run.
- The agent can change any project file, including build scripts, `Makefile`, `package.json` scripts and test code
  that the user later runs on the host. Review diffs before running project code on the host.
- Worktree mode: the agent can overwrite or delete loose objects the host has not packed yet (`--gc` closes this).
- Within one project, all named sandboxes share the home and cache volumes/state (named volumes on Linux, host
  directories on macOS), so state planted by one session persists into later sessions of the same project.
- In `ro` mode, named sandboxes of one project share the project directory. While one runs, its agent can race the
  symlink checks of another sandbox of the same project as it starts (`-n NAME`), for example by swapping a protected
  file for a symlink between the check and `podman run`, which would mount the symlink's target. Stop the other
  sandboxes of the project before starting a new one if this matters to you.
- A session can leave a background process running, which keeps the container from going idle; `stop` ends it.
- macOS with `allow_case_insensitive_fs = true`: a protected file on a case-insensitive volume can be modified through a
  differently cased name (directory deny-list overlays stay read-only; file entries are affected); agent-sandbox
  detects this after the session, it does not prevent it.

- macOS directory bind mounts: the bind source is re-validated immediately before `container run`, but Apple's CLI
  opens the directory path again in the runtime; a concurrent host writer able to replace the source directory in
  that narrow window is a residual TOCTOU risk (staged read-only file copies are opened once and copied from that
  descriptor). Every host directory bind destination nested under another host-directory bind (the home/cache
  volumes and writable external directory mounts) is validated no-follow against the deepest covering host source
  before each start, refusing symlink or non-directory components and allowing missing ones; a concurrent session of
  the same project sharing that outer directory could still race that check.
- macOS `_init` startup window: Apple container applies read-only directory mounts and native `--read-only-path`
  file overlays before `_init` runs, while `--lock-ancestor` self-binds are applied inside `_init`. A concurrent
  session of the same project can rename an ancestor in the window between the runtime applying a read-only path
  and `_init` installing the lock. `_init` verifies every expected runtime read-only path target (`--ro-runtime`,
  passed by lowering, covering directory mounts and `--read-only-path` files) is still present and `ro` in
  `/proc/self/mountinfo` after the locks and guest binds and fails closed before `/run/asb/ready` if it is missing or
  writable, which catches a moved-away/writable target at verification time but does not eliminate the
  concurrent-session startup rename window itself.

## 12. Apple container engine (macOS)

Added 2026-11-24. Everything Linux-only in this document still applies to the podman engine; this section records what
changes on macOS, the facts it was built on, and the deliberate deviations.

### 12.1 Engine choice

macOS 26+ on Apple silicon drives Apple's `container` CLI (one lightweight VM per container). There is no
podman/Podman-Desktop path: podman machine is one shared VM that mounts all of `/Users`, so per-project isolation would
be weaker. The engine is chosen at build time for the host OS (the darwin build selects Apple container, other builds
podman; `internal/app/host_darwin.go` / `host_other.go` isolate the platform wiring); `internal/engine.Engine` is the
seam, with `internal/podman` and `internal/applecontainer` as the only implementations. The podman mount plan itself
is unchanged; Linux has no ancestor-lock mounts or `_init --lock-ancestor`/`--ro-runtime` flags (its containers drop
`CAP_SYS_ADMIN` and it lowers no Apple runtime read-only paths), and the Linux golden changes are only the
`agent-sandbox.config` policy-hash labels (the hash normalizes the staged binary path). The Apple goldens are
`run-ro`, `run-worktree`, `init-binds` and `exec-tty`; `run-ro` and `run-worktree` include native
`--read-only-path`/`--masked-path` flags and guest `--lock-ancestor`/`--ro-runtime` flags, `run-worktree` and
`init-binds` cover the guest file binds/detach (section 12.8).

Checked at startup (`engine.Check`): macOS >= 26, arm64, `container system version` >= 1.8.0 (verified on 1.8.0),
and `container system status` == running. agent-sandbox never starts the service; it prints
`container system start`.

### 12.2 Verified facts (macOS 26.7.3/26.7.5, container CLI 1.8.0)

| Area | Fact | Consequence |
|---|---|---|
| Isolation | One VM per container; no user namespace, no seccomp, no no-new-privileges by default. In a plain container an unprivileged process can open `AF_VSOCK` sockets and call `personality(1)`. | `_init` and `_session` install podman's default seccomp profile; sessions go through `_session`; caps are dropped at the `_init` drop. |
| Caps | `--cap-drop ALL --cap-add NET_ADMIN --cap-add SETUID --cap-add SETGID --cap-add SYS_ADMIN [--cap-add DAC_OVERRIDE]` works; exec as uid 1000 gives CapEff=0 but the bounding set keeps added caps. | Without NNP a setuid-root binary could regain caps; `_session` sets NNP and verifies. |
| Namespaces | `container exec` joins PID 1's mount and pid namespaces; the container uses the VM's root net namespace. | `_init`'s binds and nftables rules apply to every session. |
| Bind mounts | Directories only; single files fail (`is not a directory`). `--mount type=bind,...,readonly` is enforced. 1.8.0's experimental `--read-only-path` bind-mounts an existing path (file or directory, including under a host bind) onto itself read-only, skipping missing paths silently and following symlinks; `--masked-path` replaces a file with `/dev/null` or a directory with an empty read-only tmpfs, also skipping missing paths. | In-place read-only file overlays use `--read-only-path` and are verified fail-closed by `_init --ro-runtime`; host volume markers are hidden with `--masked-path` (Stage refuses symlink/non-regular markers because it follows symlinks). Staged read-only files and read-write files keep `_init` binds; a read-write file is bound from its shared, then detached, parent directory. |
| Ownership | virtiofs shows every shared file and directory as owned by the uid:gid of the process looking at it (root sees 0:0, uid 502 sees 502:20), except that for about the first second after the sandbox starts the mounts' roots (the project, `.git`) show as 0:0; any guest uid can read and write what is shared, and writes land on the host owned by the Mac user. Named volumes are ext4. | Guest permission checks are not the boundary: what is mounted, and read-only binds, are; sessions run as the host uid, so ownership matches on both sides; git needs `safe.directory=*` in both git modes (an early session would see "dubious ownership"). |
| Volume attachment | A named volume can attach to only one VM at a time (a second container fails with VZ "The storage device attachment is invalid"); two containers can bind the same host directory concurrently and see each other's writes immediately. | Per-project home/cache state is host directories under `<data>/volumes/<project-id>/`, bind-mounted writable, instead of named volumes (3.5); old named volumes migrate automatically. |
| In-guest binds | With SYS_ADMIN, `_init` can bind files, detach shares, self-bind ancestor locks and verify mountinfo; the runtime applies native path flags before `_init`. | `container run --read-only-path` / `--masked-path`; `_init --ro-bind-from`, `--bind-from`, `--detach`, `--lock-ancestor`, `--ro-runtime`. |
| Case bypass | On default APFS, writing `.ENVRC` modifies the read-only-protected `.envrc` from the host or the guest; directories are safe. | The case gate and the opt-in (12.6). |
| Network | vmnet `default` = 192.168.64.0/24, gateway/DNS 192.168.64.1; containers on one network reach each other. `network create` gives a /24 from 192.168.64.0/18 with its own bridge, gateway and DNS forwarder (`x.y.z.1`); separate networks cannot reach each other, even from a root guest that readdresses itself. | One network per sandbox; the `vmnet` nftables profile with that network's gateway. |
| CLI | No `--hostname`, `--pids-limit`, `--security-opt`, `--userns`, `top`, or list `--filter`; 1.8.0 adds `container list --label`, `--read-only-path` and `--masked-path`; volume/network/image lists have no label filter; the name is the default hostname. | `_init --hostname`; `nproc`; `_sessions`; native `--label` for container listings; volume/network/image lists stay client-side. |
| Builder | `container build` runs BuildKit in a separate builder VM (default 2 CPU / 2 GB). | The Fedora 45 base (node + agents) builds in ~150 s; no `-m` needed. |
| Exit codes | `container exec` propagates exit codes; `container list`/`inspect` do not report a stopped container's exit code; `container logs` returns PID 1's output. | `_init` ends its log with `agent-sandbox _init: exit status N`; listing reads it for stopped containers keeping only a bounded tail of the log (the marker is last, and a sandbox can flood its log), and without it (a killed `_init`) the code is unknown and the logs are printed (section 2.4 step 6). |

### 12.3 Run lowering

`applecontainer.Lower` is pure (`Stat`/`Resolve`/`CheckShare` injected) and turns the same `mounts.Plan` into the run
argv, the guest binds and the staged copies in one pass: each expandable mount is evaluated once, PID 1 is built from
those binds with `CommandWithBinds`, and the policy hash and returned argv are rendered from that same single
lowering (the hash normalizes out labels, image, host addresses and the staged binary path), so the hash, argv, binds
and staged copies cannot describe different filesystems. Before using a host mount source it
requires `Resolve(src) == src` (the canonical real path config validation accepted; `Stat` uses `Lstat` and refuses
symlinks/special files), refusing a source that is already a symlink at validation time; this resolution check is
the shared `applecontainer.CheckSourceResolved` helper used by lowering and pre-start revalidation. Host-volume
directories are the exception because `ensureVolumes` creates them (they may not exist at first lowering): `Lower` validates their source
lexically as a clean absolute path inside the data dir's `<data>/volumes` store without following any runtime
symlink, and `Stage` revalidates the created directory with `Resolve(src) == src` and its recorded directory type
before container run. `Lower` also
records each mount's expected source type (directory or file, including host-volume directories, the staged
binary's parent directory and the shared parent directory of every read-write single-file mount, marked `Share`)
and `Stage` revalidates every source with the same shared resolution check plus type
comparison before starting, refusing a directory/file/special/symlink swap (including a host-volume path swapped
to a symlink or non-directory); a `Share` source also re-runs `CheckShare` on the recorded directory (a caller
without `CheckShare` refuses it), since the VM sees that whole folder. Nested-target validation uses those
validated types so a swapped directory source cannot skip it. `lowerRWFile` never
re-resolves the source; it shares the validated parent and re-runs `CheckShare` on that directory.
`Stage` also refuses a host-volume marker (`<volume>/.agent-sandbox-volume`) that exists but is a symlink or
non-regular file, because `--masked-path` follows symlinks; a missing marker is allowed (nothing to mask).
The policy hash also includes each staged read-only file's host `Src` in mount order, so changing a source with the
same basename and destination changes the config hash; when a secrets file exists, `--env-file <path>` is part of
the lowered `container run` argv and therefore of the hash too (editing the values does not change the hash, but
they are read only when the container starts). Directory bind sources are re-checked immediately before
each start (`Stage`) after volumes are prepared, but Apple's CLI opens the directory path again in `container run`;
a concurrent writer able to replace a directory source in that narrow window is a documented residual TOCTOU risk
(spec 11, 12.3), while staged read-only files are copied from one no-follow descriptor and cannot be swapped. Before
`container run`, every host directory bind destination nested under another host-directory bind (the persistent
home/cache volumes or any configured host directory mount, including an inner config mount inside an outer writable
config directory mount) is validated against the deepest covering mount's host directory component-by-component
no-follow: a symlink or non-directory component (planted by a session in `$HOME`, for example
`~/tools -> /opt/agent-sandbox` for a configured `~/tools/bin`, or `tools -> /opt/agent-sandbox` inside an outer
`/mnt/data` mount for a nested `/mnt/data/tools/bin`) refuses the start instead of letting the runtime resolve the
mount target onto a reserved guest path such as `/opt/agent-sandbox/bin`; missing components are allowed, file mounts
are staged/created no-follow by `_init`, ambiguous same-depth covers are refused, and a nested destination under a
named volume (whose contents cannot be inspected host-side) is refused conservatively. It turns the plan into:

- directories: `--mount type=bind,source=X,target=X[,readonly]`; every read-only directory bind target (including
  deny-list directory overlays such as `.claude/hooks`, read-only git directories, the staged binary's
  directory target `/opt/agent-sandbox/bin`, and each staged read-only file directory `/run/asb-files/<n>`) is
  recorded in
  `GuestBinds.RoRuntime` and emitted as `_init --ro-runtime=PATH` so `_init` verifies it stays mounted read-only
  after ancestor locking and guest binds; host-backed home/cache mounts (plan marks them
  `HostVolume`, source `<data>/volumes/<project-id>/<suffix>`) are lowered without `Stat` to writable
  `--mount type=bind,source=...,target=...` binds, so concurrent sandbox VMs share them, and each mount's internal
  `.agent-sandbox-volume` marker is hidden with `--masked-path PATH` so sessions cannot modify or delete host-managed
  volume state. Runtime named volume
  mounts are not produced by macOS plans and are refused fail-closed rather than lowered to a writable `-v`
  form; read-only host-backed volume mounts are refused too;
- read-only files that a host bind already shows (project, worktree, main `.git`): native
  `--read-only-path PATH` in the `container run` argv, and the path is recorded in `GuestBinds.RoRuntime` and emitted
  as `_init --ro-runtime=PATH` so `_init` verifies it is present and read-only after the ancestor locks (the runtime
  skips missing paths silently and follows symlinks; exact-path mountinfo verification fails closed for both). This is
  only for a file whose guest path is provided by the deepest mount covering it, if that is a host bind mapping the
  path to exactly the file's source; a volume in between, or a bind of another directory, means the guest path is not
  that file, and it is staged instead;
- overlay ancestor locks: `mounts.OverlayAncestors` walks the full chain of mounts covering each read-only
  overlay, outermost first, and adds the missing non-mountpoint ancestor directories of every segment whose outer
  governor is a writable host bind or host-directory-backed volume (such as the home volume and
  `~/.kube/config` in the README example); a directory between two covering mounts is locked too, while segments
  under a read-only cover or a runtime named volume add nothing. Segments under the sandbox-private host-backed
  home/cache volumes are locked defensively (guest mount points stay stable; no host file is protected, those
  directories are the sandbox's own state). Lowering passes them as `_init --lock-ancestor=PATH`; `_init`
  recursively self-binds each so renaming the parent fails with `EBUSY` while any nested runtime read-only mount
  underneath is preserved. Native `--read-only-path` does not lock ancestors (verified: renaming the parent moves
  the read-only file mount away and leaves a writable path), so those ancestors are locked too. Runtime named
  volume providers are never guest-locked; lowering also passes every runtime read-only path target (read-only
  directory mounts and `--read-only-path` files) as `--ro-runtime=PATH`, verified in `/proc/self/mountinfo` after the
  locks and binds;
- all other read-only files (a `mounts` entry such as `~/.kube/kind.yaml`): copied to
  `<data>/staged/<container>/<n>/` and mounted read-only at `/run/asb-files/<n>`, then
  `_init --ro-bind-from=/run/asb-files/<n>/<file>:<dst>` (the native `--read-only-path` cannot bind a different
  source); `/run/asb-files/<n>` is recorded in `RoRuntime` like every
  other read-only directory bind target, so `_init` verifies it stays read-only; the staged file's basename is
  validated for the same
  `:`/`,`/`=` characters as other Apple mount paths before the bind is appended, so an unrepresentable basename is
  refused during lowering rather than by `_init`; the staging dir is cleared before each start. The source is
  opened once, without following symlinks (`O_NOFOLLOW_ANY` on macOS, so no component may be one) and without
  blocking, and only that descriptor is checked and copied: the source's directory may be writable by another
  sandbox;
- read-write files: the file's real parent directory is mounted read-write at `/run/asb-shares/<n>` (once per
  directory), then `_init --bind-from=/run/asb-shares/<n>/<file>:<dst> --detach=/run/asb-shares/<n>` binds the file and
  unmounts the share before the ready file, refusing to start if it is still mounted. Sessions see the file, not its
  siblings; the VM keeps the share for the sandbox's lifetime, so config validation (`CheckShare`) accepts the file
  only if its folder passes as a read-write directory mount and contains neither `$HOME` nor any protected path
  (`~/todo.txt` is refused); a dot-directory component below `$HOME` at any depth is refused too. The file's
  basename and destination are validated for the same `:`/`,`/`=` characters as other Apple mount paths, and the
  shared folder is recorded as a `Share` source check that `Stage` revalidates for resolution and directory type
  and re-runs `CheckShare` on immediately before `container run`, so replacing the folder with a symlink, a
  non-directory, or a path failing `CheckShare` after lowering is refused; replacing it with another ordinary
  directory at the same path that also passes `CheckShare` remains the path-based residual TOCTOU window of other
  directory bind sources (section 11). A hard-linked staging copy does not work: Apple finds
  shared files by file ID, and macOS resolves a hard-linked file's ID to the name the host used last, so host access by
  the real path makes the guest's opens fail with `EACCES`;
- the staged binary's directory at `/opt/agent-sandbox/bin`, run as `/opt/agent-sandbox/bin/agent-sandbox`.

Run flags: `run -d --name asb-<id>-<name> <labels> --cap-drop ALL --cap-add NET_ADMIN --cap-add SETUID --cap-add
SETGID --cap-add SYS_ADMIN --cap-add DAC_OVERRIDE --memory M --cpus C --ulimit nproc=P --network asb-<id>-<name>
<mounts> [--read-only-path PATH…] [--masked-path PATH…] [--env-file <secrets>] <image>
/opt/agent-sandbox/bin/agent-sandbox _init --network=… --net-profile=vmnet
--hostname=asb-<dir> --vmnet-gateway=<gw> … [--lock-ancestor…] [--ro-bind-from…] [--bind-from…
--detach…] [--ro-runtime…]`. When a secrets file exists it is passed to `container run` with native `--env-file`,
the same model as Linux (section 3.2); its path is part of the argv and policy hash. File
mounts are staged only when a container is about to start (`Sandbox.Stage`), after a previous one and its staged
files are removed. A failed `container run`, ready check or stage removes the staged copies too, so a kubeconfig
copy is not left on disk even when `container run` fails or a fresh start is cancelled; `stop` removes the staged
copies first and then the network, and reports both errors if both fail: a network that cannot be removed must not
keep a copy of a kubeconfig on disk. Staged copies are also removed when container removal fails (in stop, replace,
exited-container cleanup and prune), while the network is removed only once the container is actually gone.

Apple's CLI differs from podman's in two verified ways (container 1.8.0) that the code accounts for:
`container exec` on a stopped or missing container exits 1 (`Error: container X is not running`, `... not found`),
never 125, and a command's own exit code passes through unchanged. The idle-race retry of section 2.4 therefore never
fires: retrying on 1 could not be told from the command's own exit 1 and might run it twice, so a lost race is
reported as the CLI's error and the user runs the command again; the engine capability `RetriesExecOn125` (true only
for podman) controls this rather than comparing engine display names. `container exec` of the ready probe
(`_ready`) also exits 1 for a dead container, so `ProbeReady` maps those diagnostics to 125, which makes the wait check the container at once and report
an early `_init` failure with its logs instead of polling to the timeout; it parses the structured
`container <name> not found`/`container <name> is not running` diagnostics (via the shared not-found parser and an
explicit not-running check) so sandbox names containing `helper` still map to 125 while config-file or unrelated
helper diagnostics do not. And `container image delete` removes an
image a container uses (1.8.0 still does not check container use), so `ImageRemove` refuses any
image a container in any state uses — including a foreign
container using another tag of the same image ID — which keeps `prune` and the project-image cleanup from removing it.
Missing-object detection requires exit code 1 and the CLI's object-not-found diagnostic shape
`Error: <kind> [name] not found[: name]` naming the object kind (image, volume, network, container), or 1.8.0's
stop/delete wrapper `Error: notFound: "<kind> with ID <name> not found"`; other
failures, even with an unrelated `not found` message such as `image config file not found` or
`container config file not found`, are errors. Volume and network delete in 1.8.0 report a missing object as
`Error: failed to delete one or more <kind>s: [names]`, which does not say why deletion failed; `VolumeRemove` and
`NetworkRemove` confirm the object is gone with a post-delete inspect before ignoring it, so in-use or other real
failures still error. `ImageRemove` passes `image delete --force` (ignoring only not-found images; the same delete text is used for missing
and failed images) while keeping its manual in-use guard.
`ListContainers` passes repeated native `--label key=value` flags (1.8.0) and trusts the CLI's filtering; volume,
network and image lists have no label filter and remain client-side. `ListImages` counts containers by the parsed
`configuration.image.descriptor.digest` matched to image list IDs (normalizing the `sha256:` prefix), falling back
to the image ID label and reference/tag when no digest matches, so a moved tag does not undercount an old image and
`ImageRemove` still refuses it. `ImageTags` and `ListImages` share one predicate skipping empty, `<none>` and
`repo:<none>` names, so an untagged image has no tags and a sandbox running it is stale; `ListImages` also registers
only valid tag names in its reference fallback map and skips placeholder/empty container references, so a container
with a placeholder reference never increments unrelated placeholder-tagged images' container counts. `stop --all`
continues past a per-sandbox cleanup error and returns the joined errors. Engines whose IDs are names (Apple) expose
`ContainerIDsAreNames` so `status` prints full IDs instead of podman-style 12-character prefixes. On macOS the wrapper
holds the exclusive data-dir
`bin-stage.lock` from before computing live binary hashes/staging through `Sandbox.Ensure` (`container run`) and
releases it before exec (and on every error path), so concurrent starts cannot prune a staged directory pending
container creation; Linux needs no lock because a running bind mount keeps the old file inode.

`DAC_OVERRIDE` is kept only until the drop: `_init` creates the missing components of a file mount's destination, and
root without it is subject to the permissions of the directories above. It does not survive into sessions. The whole
walk is fd-relative with `O_NOFOLLOW` on every component: `_init` refuses a symlink, non-directory parent or
non-regular existing target (also for a file that exists), and creates missing components with `mkdirat`/`openat`
relative to the opened parent directory using the filesystem uid and gid of its owner (`setfsuid`/`setfsgid` on a
locked thread, verified, then restored; while the fsuid is not 0 the kernel also drops `DAC_OVERRIDE` for that work).
Creation is idempotent: `EEXIST` from a concurrent sandbox is accepted only after opening the existing entry without
following symlinks and verifying it is the expected non-symlink directory or regular file. Binds mount via
`/proc/self/fd` descriptors opened without following symlinks; every bind reopens the target through its pinned
parent after mounting and verifies it is still the same file, and a read-only bind then sets read-only with
`mount_setattr`, failing closed if the path changed. So `~/.kube` in the session-owned home volume belongs to the
session user, who can write `~/.kube/cache`, and the container still needs no `CAP_CHOWN`; below a root-owned
directory the new components stay root's.

Sessions: `container exec -i [-t] --uid U --gid G --workdir W <--env ...>
<container> /opt/agent-sandbox/bin/agent-sandbox _session --uid U --gid G -- CMD` uses the same session env as
Linux (`TERM`/`COLORTERM`/`LANG`/`ZELLIJ` pass-through names, anti-telemetry defaults, config env sorted by key,
credential profile keys as key-only `--env KEY`, then cache/GIT_CONFIG/proxy wrapper env); no secret values are
passed on exec argv: `secrets.env` reaches the container environment at container start via `--env-file` (section
3.2), and profile values reach `container exec` through its process environment (section 3.6). `HOME` is passed explicitly (Apple exec has
no passwd entry for the host uid); `safe.directory=*` is added through `GIT_CONFIG_COUNT`/`KEY`/`VALUE` in both git
modes because for about the first second after the sandbox starts the root of a virtiofs mount appears root-owned
(0:0), and git refuses such a repository (verified; the first command of a fresh sandbox fails otherwise). Home and
cache state are host directories under
`<data>/volumes/<project-id>/<suffix>` prepared under the per-volume lock (section 3.5): fresh directories copy the
home seed host-side preserving mode/timestamps into a staging directory, write `.agent-sandbox-volume`, rename
atomically, and write the out-of-band `.ready` marker last; the directory ownership/mode lets the session user write
it. Old named volumes from earlier builds are migrated by a labelled one-shot container running as root with
`CAP_DAC_OVERRIDE` (`CopyVolumeArgs`): it checks `/from/.agent-sandbox-volume`, copies each top-level entry
(including hidden names; not `/from/.`, whose root timestamps cannot be preserved on the virtiofs bind root) to a
staging bind `/to/` preserving mode/timestamps, rewrites the marker last, and the host renames staging into place
and removes the old volume only after the ready marker is written. An uninitialized old volume is not copied; a
failed/interrupted
copy leaves the old volume intact and the staging directory is discarded/cleaned (repairing read-only modes
without following symlinks) and retried. Helper containers
carry the volume's project labels plus `agent-sandbox.volume=<old-volume>`, so leftovers are found by the next start
and `prune containers` (section 3.5). Runtime named volumes are never used on Apple container: every plan volume
carries its host directory, and `applecontainer.InitVolume` refuses, so the host-directory path and the migration
helper above are the only volume helpers.

The policy hash (`ConfigHash`) is the sha256 of the lowered argv without labels, image, the content-addressed path
of the staged agent-sandbox binary and `--host-addr`, plus the host `Src` of every staged read-only file in mount
order, computed from the same single lowering that produced the returned argv, so it covers network, mounts,
resources, native `--read-only-path`/`--masked-path` flags, staged file sources, the secrets env file path when
present and the `_init` flags, while upgrading
agent-sandbox changes only the binary label (stale), not the policy hash. Editing the secrets file's values does not
change the hash, but creating or deleting the file changes the `--env-file` argument and therefore the hash; the
values are read only when the container starts either way. Labels are the same constants as podman.

### 12.4 `_init` and the session shim

`_init` is unchanged for Linux. On macOS (`--net-profile=vmnet`) it first sets the hostname (which the profile refuses
without `CAP_SYS_ADMIN`), sets `no_new_privs` on every thread (it is per thread, and the proxy is forked from any of
them; podman sets it for the whole container) and installs podman's default seccomp profile, so the rest of setup, the
allowlist proxy and every child run under both, as under podman. After starting the proxy, `_init` reads
`/proc/<pid>/status` and requires all four uids and gids 65533, no supplementary groups, empty
inheritable/permitted/effective/ambient capability sets, `NoNewPrivs: 1` and `Seccomp: 2` (as strict as `_session`),
killing the proxy and failing the setup otherwise. It creates missing file-bind
targets fd-relative no-follow, ensures each `--lock-ancestor` directory exists and recursively self-binds it
(verifying each is a mount point in `/proc/self/mountinfo`), then applies `--bind-from` and `--detach` (verifying the
shares are gone) and `--ro-bind-from` after nftables and before the privilege drop, and verifies every staged
read-only target and every expected runtime read-only path target from `--ro-runtime=PATH` (read-only directory
mounts and `--read-only-path` files) is present and has
`ro` in `/proc/self/mountinfo` (the flag validates clean absolute paths other than `/`); any failure exits before
`/run/asb/ready`. The native runtime path flags (`--read-only-path`/`--masked-path`) are applied before `_init`
runs; `--read-only-path` skips missing paths silently, which `--ro-runtime` catches fail-closed. For a staged file
bind, missing parent directories (for example `~/.kube`) are created no-follow (refusing a symlink or
non-directory parent) before the `--lock-ancestor` self-bind, which opens the directory no-follow. `--ro-bind-from` and `--bind-from` values are `SRC:DST` with both paths absolute and neither containing `:`, which the encoding cannot express; `_init` validates both. Its last log line is `agent-sandbox _init: exit status N`, also when its arguments do not parse: cobra hands `_init`'s raw arguments to `initd.MainArgs`, so every argument error (a malformed `SRC:DST` bind, a bad value such as `--idle=bogus`, an unknown flag or a positional argument) is logged as `agent-sandbox _init: …` and followed by the marker on the vmnet profile, wherever `--net-profile` appears; `initd`'s one exit path writes the marker for argument errors and for `Main` alike. A malformed `/proc/self/mountinfo` line that still carries a mount point is never treated as absent: the read-only and mount-point checks reject that target, and the detach check treats it as still mounted (all fail closed). `_session` is the no-new-privileges
replacement (section 4.3): it sets `no_new_privs` on every thread (AllThreadsSyscall), installs the same filter with
`SECCOMP_FILTER_FLAG_TSYNC`, and requires all four `Uid` fields to equal the requested non-root uid, all four `Gid`
fields to equal the requested non-zero gid, no supplementary group other than that gid, zero `CapInh`, `CapPrm`,
`CapEff` and `CapAmb`, and `NoNewPrivs: 1` and `Seccomp: 2` in `/proc/self/status`.

The container itself has no user namespace, but an unprivileged session can create one (for example `unshare -U`).
A read-only guest bind inherited from the parent namespace stays read-only there and cannot be remounted writable
or unmounted into view; the integration test checks this.

The filter (`internal/seccomp`) compiles the embedded profile (containers/container-libs
`common/pkg/seccomp/seccomp.json` at `common/v0.70.0`, as podman 6.2.1 uses) for arm64. Includes and excludes are
evaluated for `SandboxCaps`, podman's `--cap-add` set; where rules overlap the more restrictive wins, as in libseccomp
(errno rules before allow rules); a foreign architecture is killed and unknown syscalls get `ENOSYS`. Syscall numbers
are generated from `golang.org/x/sys`. `_sessions` prints `initd.CountSessions("/proc", …)` minus its own pid, the
allowlist proxy (uid 65533) and the nobody uid (65534), matching podman's `SessionCount` (which excludes
nobody/65534/65533); Apple has no `top`, so `status` uses it. It runs as nobody (`--uid 65534 --gid 65534 --workdir
/`) and only reads `/proc`; sessions cannot reach it.

### 12.5 Network (vmnet profile)

`NetInputs.Profile` is `pasta` (Linux) or `vmnet`. For `vmnet`, `dnsForwarders` accepts only `NetInputs.Gateway`
(`--vmnet-gateway`, from `container network inspect`) and fails closed if it is missing, not IPv4 or absent from
`/etc/resolv.conf`. Rule order is unchanged: lo, NDP, DNS (to the gateway only), allow_cidrs,
the private set, on-link prefixes and host addresses, then accept. Goldens: `restricted-vmnet`, `allowlist-vmnet`
(gateway 192.168.64.1) and `restricted-vmnet-own-network`.

Each sandbox's network is named after its container and carries `labels.Network`. `run` ensures it before lowering
(creating it if missing, tolerating a parallel create) and passes its gateway to `_init`; a replaced container reuses
it, so the gateway and config hash stay the same. `run` holds the sandbox lock `$XDG_RUNTIME_DIR/agent-sandbox/
<container>.lock` (the same lock `Sandbox.ensure` uses) from the network ensure through the container start, and
`Sandbox.EnsureHeld` does not take it again: a concurrent start of the same sandbox either finishes entirely first
(its container keeps the network) or waits and then ensures the network itself, so a failed start cannot remove a
network another start adopted and is about to use. An existing same-named network must be an agent-sandbox network with
this sandbox's labels (managed plus project root, project ID and sandbox name); an unlabelled or foreign/mismatched
network is refused, never adopted or deleted. `EnsureNetwork` and `NetworkRemove` validate that expected
`labels.Network` set is complete (managed value plus non-empty project root, project ID and sandbox name) before any
inspect/create/delete call, so a partial expectation errors even for an absent network and never touches the CLI. A
network created by `EnsureNetwork` is removed again with a non-cancelled short-timeout cleanup if a post-create
inspect, label/gateway validation or cancellation step fails, and cleanup re-inspects and re-validates full
ownership before deleting (a network swapped to foreign/unlabelled labels is refused untouched); `EnsureNetwork`
reports whether this call created it. After a failed start (including a refused reuse with an old container still
running, or a lowering error before any container exists), the wrapper removes the network only when this invocation
created it, holding the sandbox lock `$XDG_RUNTIME_DIR/agent-sandbox/<container>.lock` (the same lock `Sandbox.ensure`
uses), and only if `ListContainers(labels.Lookup(proj.ID, sandboxName))` finds no container for that project/sandbox;
a lock or list error keeps and logs the network, a pre-existing network is never removed, and the listing and
removal run on a non-cancelled context bounded by the 15 s network timeout so a wedged runtime cannot hang cleanup
after a cancelled start. When network create
returns an error that may have committed (cancellation, timeout or an ambiguous CLI failure, not a definitive
parallel-create rejection such as already-exists or pending-operation), `EnsureNetwork` probes with a non-cancelled
short context: if the network exists carrying this sandbox's complete expected labels it is returned as possibly
created (`created=true`) with the original error without deleting it itself, because labels do not prove this call
created it; the caller's locked cleanup above then removes it only when no container remains. A missing network is not
deleted and a foreign/unlabelled one is refused untouched; a definitive parallel-create error keeps the existing
adopt-the-winner semantics after label validation. `NetworkRemove` takes the
expected complete `labels.Network` set (managed plus project root, project ID and sandbox name), validates full
ownership before `delete`, and refuses unlabelled networks, foreign/mismatched labels and incomplete expectations
(for example an unknown project root); `stop` builds the expectation from the container's labels, `run`'s cleanup
uses the project and sandbox name, and `prune.Network` carries `labels.Network` with the item's project/root/id/name
while `prune.Make` validates that the network's own label map carries that complete set matching the project root
(keeping networks with missing, corrupt or foreign own labels rather than planning/removing them). `stop` removes it
after the
container; `prune` removes it with its container, or when its container is gone (`prune.Network`, after containers).
Networks without `--subnet` take /24s from vmnet's
192.168.64.0/18 pool (64, `default` included); creating one beyond that makes Apple's network helper hang, so
`EnsureNetwork` refuses at 64 and every `container network` call has a 15 s timeout whose error names the
`container system stop`/`start` recovery and the `launchctl bootout` fallback (for `list`, generically, since it
names no single network). Every listed network whose
subnet overlaps the pool, or whose subnet is missing or unparseable, counts toward the 64-entry cap: the check fails
closed on a listing it does not understand (no fallback), so a malformed or foreign listing can refuse a create
before 64 valid pool entries exist, with the same pool-full error. `container network prune`
(global) is never used.
Measured: macOS vmnet accepts a TCP connection to the gateway's non-DNS ports and closes it before the host listener
sees
it, so that case does not distinguish `open` from `restricted`; LAN addresses and other containers do.

### 12.6 Case-insensitive volumes

Default APFS is case-insensitive; the dentry of `.envrc` is the same for `.ENVRC`, so neither a host nor a guest
read-only bind stops the write (also reproducible under podman machine). agent-sandbox refuses to start when the
project, worktree, main `.git` or a read-write `mounts` source is on such a volume, unless the global-only
`allow_case_insensitive_fs = true` is set. The gate covers the project, the worktree, the main `.git` (in both `ro`
and worktree modes, including the target of a `.git` gitdir file when it exists as a directory) and every
read-write `mounts` source. With the
opt-in, the first run records a persisted baseline of sha256+mode (permission bits including
setuid/setgid/sticky) for every existing regular file in the resolved deny-list; snapshots walk the path components
below the pinned tree root fd-relative with no-follow, check the final entry kind before opening, open regular
entries `O_NOFOLLOW`, stat and hash the same descriptor, and skip symlinks/non-regular files (including a symlink in
any parent component and Unix-domain sockets, whose open otherwise returns ENXIO). `scan.Compare` reports
changes/deletions against it, and
`scan` matches deny-list components and nested `.GIT` entries with `EqualFold`, checking the exact configured
spelling and every case-folded sibling path (a distinct `.ENVRC` beside `.envrc` on a case-sensitive volume is
reported; a fold that cannot enumerate never drops the exact configured spelling from the candidates, each candidate is looked up no-follow, and one whose intermediate directory cannot be opened is skipped, which the walk reports separately as an unscanned directory), reporting symlinked intermediate components as findings for the exact spelling and every discovered
folded candidate rather than silence, and treating a top-level `.GIT` as expected only when it and `.git` are the
same no-follow directory entry (a real case-insensitive alias; a sole `.GIT` on a case-sensitive volume is
reported even with the opt-in). The ro/worktree case gate resolves `hostgit.GitDirs` once per run and reuses that
result for the mounted/scan git dir; a `.git` file's gitdir target is included in the case gate only when it exists
as a directory, so a dangling `.git` file target is skipped by the case check instead of failing the macOS
case-sensitivity probe with ENOENT (git in the sandbox still reports the broken repository). `overlayCovers` requires
the overlay key to exist with the same no-follow inode
identity on case-insensitive aliases; a missing exact-spelling overlay key never covers a distinct existing folded
sibling.
Each mounted tree has its own baseline keyed by its canonical absolute path: the project root keeps
`state/<project>/case-baseline` (compatible with existing ro-mode baselines), and a worktree uses
`state/<project>/case-baseline-<sha256(tree)[:16]>`, independent of the sandbox name, so worktrees never compare
against or overwrite another tree's protected files. At startup, protected files that appeared since the baseline
was recorded are merged into it without overwriting old entries, so deletions stay reportable and a file that was new
at the start of a later session is compared. A clean session of a tree replaces its baseline even when findings
recorded for another tree remain in the shared findings file. If a run reported any finding of that tree (a hash or
mode change, a newly created deny-list path, or a nested `.git` found by the scan), the baseline records that;
deleting the findings file after reviewing is the user's acceptance, and the next startup snapshots the current files
as the new baseline. Findings and baseline updates, including the post-session protected snapshot and comparison, are
serialized by a per-project state lock; a clean session reloads the baseline under the lock and preserves a
concurrent session's `Findings=true` marker rather than overwriting it. A scan-load error never replaces or removes
the findings file, and a lock failure still prints the current findings warning, so a concurrent clean scan cannot
delete another session's finding, hide it or reset its marker. Baseline loading rejects
malformed object shapes (`{"files":null}`, unknown fields, non-object files) and legacy plain maps with non-absolute
keys. A change made after a clean session (by a background process, another session or the host) is still reported.
The macOS integration test exercises the opt-in on a case-sensitive APFS volume by creating distinct `.ENVRC`
beside `.envrc` and `.GIT` beside `.git`, asserting both findings and clean-session baseline updates; the unit sibling
tests skip when their temp filesystem is case-insensitive. `hostfs.CaseSensitive` uses `pathconf(_PC_CASE_SENSITIVE)`
(no cgo; the constant is 11), accepts only 0/1 as
definite answers (`-1` even with no errno, or other values, is indeterminate) and falls back to a read-only
case-swapped name probe that never crosses a mount boundary/device change to probe another filesystem (fail closed
if no component on the target volume has a letter). `fspath.Canonical` resolves the on-disk case of existing
components and rewrites the
`/System/Volumes/Data` firmlink spelling to `/` only when the original and rewritten paths resolve to the same file
(`os.SameFile` on their deepest existing components); a non-firmlinked path is left unchanged, and if the firmlink
root cannot be statted the prefix is treated as the alias (fail closed). The bare `/System/Volumes/Data` root and
its `/System`/`/System/Volumes` ancestors are always treated as `/` (fail closed) for validation, since they are
distinct mounts from `/` but expose the whole Data volume including `$HOME` and other projects. Config mount
validation, `$HOME`/config/data/runtime comparisons, project overlap checks and host git hooksPath/include checks
compare canonical paths, including symlinked and firmlinked spellings and ancestors containing protected paths, so
protected paths cannot be mounted or shadowed under another spelling; a guest destination is only canonicalized
for validation and returned with its clean expanded spelling. `resolve()` canonicalizes the project root and the
data/config/runtime directories consistently,
so one on-disk spelling has one project ID, trust record, baseline and volume store; `prune` outside a project
(`--all-projects`, `--orphaned`) uses the same canonicalized paths before listing or removing anything, so a
symlinked `$HOME` or data dir cannot make the no-follow volume store walk refuse the path or look at another
spelling; `$HOME` keeps its raw host
spelling as the guest home mount destination and session HOME, and host-side protected-path/overlap comparisons
canonicalize the resolved path. When `$HOME` is a symlink the project still mounts at its canonical real host path,
so a project under the resolved real home is not lexically nested under the raw guest `$HOME` (section 2.2). The
post-session scan reports in-tree deny-list paths reached through a symlinked
intermediate component for the exact configured spelling and for case-folded candidates discovered through that
symlink's name (without following the target), while snapshots skip the target (and skip non-regular entries such as
Unix sockets); an overlay key that does not exist does not cover a distinct folded sibling. The README documents
`diskutil apfs addVolume … "Case-sensitive APFS" Code` and the residual risk. When the data dir is on a
case-insensitive volume and the project root is not, worktrees go to `.agent-sandbox-worktrees` at the root of the
project's volume instead (section 5.3); the mount point comes from `statfs`.

### 12.7 Spike results

1. Nested mounts: a host home directory bind at `/Users/<u>` plus a project bind below it work in either flag order;
   no depth sorting. A named volume can attach to only one VM at a time: starting a second sandbox of the same
   project failed with VZ "The storage device attachment is invalid", and this is not transient for a concurrently
   shared volume. Two containers can bind the same host directory concurrently and see each other's writes
   immediately, so home/cache state is host-directory-backed on macOS (section 3.5).
2. Images: `image inspect`/`image list --format json` expose a stable manifest-list digest as `id` and keep build
labels.
   Tagging creates one list entry per tag with the same id. One builder wedged (`reset healthcheck failure`); `container
   builder delete` fixed it.
3. `--ulimit nproc=N` caps processes per uid and is inherited by `container exec`; it is a faithful stand-in.
4. The upstream Fedora 45 Containerfile (node + agents) builds in ~150 s with the default 2 GB builder; no `-m`.
5. `container run -d` returns (~0.8 s) before PID 1 runs; the ready file appeared ~1.9 s after start, so the 10 s ready
   poll is ample.
6. `unix.Pathconf(path, 11)` works without cgo: 0 on default APFS, 1 on a case-sensitive APFS image.
7. Per-sandbox networks: two `network create` networks and `default` cannot reach each other (IPv4, IPv6, ICMP, TCP,
   UDP), also from a root guest with `NET_ADMIN` that readdresses itself or changes its MAC; each reaches the internet,
   its own DNS forwarder and the Mac. Create takes ~0.2 s; a stopped container still pins its network.
8. Read-write file mounts: a hard link in a staged directory carries writes until the host looks the file up by its
   real path; then the guest's opens fail with `EACCES` until the staged name is looked up again. Sharing the parent
   directory, binding the file and detaching the share (`umount -l`) keeps edits flowing both ways and hides the
   siblings from the guest.

### 12.8 Testing

Unit tests cover the lowering goldens in `internal/applecontainer/testdata/`: `run-ro` and `run-worktree` (both
built with production `CommandWithBinds` PID 1 binds, native `--read-only-path`/`--masked-path` flags,
`--lock-ancestor`/`--ro-runtime` flags and policy hash, including the staged binary directory target
`/opt/agent-sandbox/bin`; `run-ro` also includes `--env-file`),
`exec-tty` (`container exec` through `_session --uid --gid` with the session env order and no secret names), and
`init-binds` (`--lock-ancestor`, `--ro-bind-from`, `--bind-from`, `--detach`, `--ro-runtime`). Unit
tests also cover single-pass lowering and one `Stat` per mount, native `--label` container filtering argv, source
symlink-swap and
type-swap refusal, staged-source and env-file policy hashing, `CheckShare` revalidation, staged read-only file
basename validation, host-volume source lexical validation and Stage symlink/non-directory revalidation plus
host-volume marker validation for `--masked-path`, the vmnet
rulesets, shared `/proc/status` parser table tests covering both `_session` and unprivileged verifiers (including
requested uid/gid and gid 0 refusal), shared mountinfo parsing/escaping tests for all three predicates, runtime
read-only runtime path mountinfo validation (present `ro` passes; missing/writable fail, including native
`--read-only-path` files), the seccomp filter's decisions
(run in a small BPF interpreter), network create/remove/prune planning (labels, ownership, pool cap, ambiguous and
parallel creates, timeout hints), the exit marker, `_sessions`, `_ready`, selfbin byte staging and live-hash
pruning, staged copies (including removal on failed run and fresh ready-check errors), volume-init recovery with
both fake engines including non-empty read-only (`0555`/`0000`, nested) marker directories and marker-script
shape/no-seed repair checks, host-directory volume creation/seed-once/concurrent starts/migration success/failure/retry and
label-collision refusals with fake engines, unmarked project-dir refusal, unknown-suffix filtering, read-only
directory cleanup and no-follow removal, prune/status of host volume dirs, stale state and orphaned project
metadata, ready checks when reusing a running sandbox (including unreadable session counts), policy hashes and
single-pass lowering, the case gate and path aliases, `projectCaseDirs` including the main git dir only when an
existing directory and a single `GitDirs` lookup per run, case-folded scan sibling/overlay comparison (including
distinct `.ENVRC` siblings and a top-level `.GIT` beside `.git`), symlinked deny-list parents in exact and folded
modes, Unix-socket snapshots, mode bits/symlink handling, malformed baselines, per-tree persisted case baselines,
concurrent baseline marker preservation, lock-failure warnings, `GitIncludes` prepare/compare behaviour, worktree
placement/admin-symlink/read-only-plan tests, mount ancestor/Data-root refusals, network label ownership and
post-create cleanup, host-volume unreadable-directory repair, image digest/tag handling, CLI signal wiring, and the
scan changes. The darwin integration suite is listed
in section 9 and exercises direct proxy-bypass attempts in allowlist mode, session uid/gid/groups, non-vacuous
privilege/nftables/read-only refusal checks, worktrees on a case-sensitive volume and the old-worktree refusal,
directory- and file-alias case behavior, failed `_init` logs, and two concurrent named sandboxes of one project
sharing home/cache state (section 3.5). The Linux goldens are frozen by default; new behaviour gets new goldens.
The Linux golden changes are only the `agent-sandbox.config` labels in the run goldens because the policy hash
normalizes the staged binary path; the podman mount plan itself is unchanged, and Linux has no `--lock-ancestor` or
`--ro-runtime` flags. `make integration` needs the real runtime and is not run in CI; run it on each affected host
OS when touching runtime or isolation.

### 12.9 Release artifacts

`.goreleaser.yaml` builds Linux amd64/arm64 binaries (`CGO_ENABLED=0`, `-trimpath`, `-s -w`) and a darwin/arm64
binary with `-tags asb_embed` (`CGO_ENABLED=0`, `-trimpath`, `-s -w`, `mod_timestamp`). Its `before` hook
cross-builds the static linux/arm64 guest binary (`CGO_ENABLED=0 GOOS=linux GOARCH=arm64`, `-trimpath`, `-s -w`)
into `internal/selfbin/embedded/agent-sandbox-linux-arm64` because the release runs on Linux while the Makefile only
builds it on darwin/arm64 hosts; the darwin binary embeds it and remains the single file a macOS user installs (the
same artifact `make build` produces). Release archives are named
`agent-sandbox_<version>_<os>_<arch>.tar.gz` and include `LICENSE`, `NOTICE` and `README.md`; `checksums.txt`
covers every archive, and a keyless Sigstore (cosign v3 bundle) signature `checksums.txt.sigstore.json` is published
alongside it by `.github/workflows/release.yml` (triggered by `v0.*` tags, using goreleaser-action v7, cosign and
syft with `id-token: write`/`contents: write`). An SBOM per archive is generated with syft. The README documents
verifying the checksum file with `cosign verify-blob` and checking the archive's sha256 line before extracting the
single `agent-sandbox` binary. The darwin binary is not notarized; archives downloaded with a browser carry the
quarantine attribute, so the README documents removing it with `xattr -d com.apple.quarantine` (curl downloads do
not quarantine).
