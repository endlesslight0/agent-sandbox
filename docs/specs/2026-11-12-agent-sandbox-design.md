# agent-sandbox: design

Date: 2026-11-12
Status: approved design, revised 2026-11-13 after security review; not yet implemented
Module: `k8c.io/agent-sandbox` (Go 1.27, single module)

## 1. Purpose and threat model

`agent-sandbox` is a CLI wrapper around rootless podman. It runs AI coding agents (`claude`, `opencode`, `pi`, ...)
in permissive mode, in a per-project container that can see only the project.

The adversary is the agent itself, which may be wrong, prompt-injected, or overeager. The agent may do anything inside
the project. Outside the project it should be able to do as little as possible:

- no access to host secrets (`~/.ssh`, `~/.gnupg`, cloud credentials, other repos, host agent config);
- no path to code execution on the host, either directly or by planting files that the host runs later;
- no lateral movement to the host or LAN by default;
- optionally, no exfiltration (allowlist network mode);
- no persistent state inside the sandbox beyond what the user put in the image, the project, and the project's own
  named volumes;
- no state shared between the sandboxes of different projects, so an agent in project A cannot plant anything that
  runs in project B's sandbox.

Non-goals: protecting against kernel or runtime escapes (rootless podman, user namespaces, seccomp and SELinux on
Linux; Apple container's per-sandbox VM and the `_session` shim on macOS), multi-user setups, Docker support, Windows,
Intel Macs, and podman/Podman Desktop on macOS.

Primary target host: Fedora, rootless podman 6.x, SELinux enforcing, ext4/btrfs. Secondary: macOS 26+ on Apple silicon,
Apple `container` 1.7+ (section 12).

## 2. CLI and project identity

### 2.1 Project resolution

- Project root: walk up from `$PWD` to the first directory containing a `.git` entry (a directory or a file). If none
  is found, use `$PWD`. Do this in Go and **never invoke host `git` for discovery**, because a hostile repo's
  `core.fsmonitor` and similar settings must never run on the host. Where host `git` is unavoidable (worktree mode),
  it is always run hardened (section 5.4).
- The project root is refused when it is `$HOME` or above it (a dotfiles repo with `~/.git` would otherwise make the
  whole home the project), when it overlaps the agent-sandbox config dir, the data dir, `$XDG_RUNTIME_DIR`, `~/.ssh`
  or `~/.gnupg`, or when it contains `:` or `,` (podman's `-v` syntax cannot express them).
- Project ID: `<basename(root)>-<hex(sha256(abs root path))[:8]>`. Two checkouts of the same repo get two separate
  sandboxes.
- Sandbox name: `-n/--name NAME`, default `default`.
- Container name: `asb-<project-id>-<name>`.
- Labels. This table is the only list of them, and `internal/labels` is their only definition in code; everything
  else refers to these. Objects are found by label and never by parsing names. Keys and values never change: a
  container, volume or image an older version created would no longer be found or pruned.

  | Label                      | Value                                                   | On                                  |
  |----------------------------|---------------------------------------------------------|-------------------------------------|
  | `agent-sandbox`            | `1`                                                     | containers, volumes, images         |
  | `agent-sandbox.project`    | absolute project root                                   | containers, volumes, project images |
  | `agent-sandbox.project-id` | project ID                                              | containers, volumes, project images |
  | `agent-sandbox.name`       | sandbox name                                            | containers                          |
  | `agent-sandbox.git-mode`   | `ro` or `worktree`                                      | containers                          |
  | `agent-sandbox.image-id`   | runtime image ID the container was started from          | containers                          |
  | `agent-sandbox.binary`     | sha256 of the agent-sandbox binary that started it      | containers                          |
  | `agent-sandbox.config`     | hash of the policy the container enforces (section 2.4) | containers                          |
  | `agent-sandbox.kind`       | `base` or `project` (section 3.3)                       | images                              |

  A sandbox is looked up by `project-id` and `name`. `project-id` finds a project's volumes for cleanup, and
  `project` lets `prune --orphaned` tell whether the project still exists (section 2.5); volumes from before the
  `project` label have only the ID. A project image inherits its base's labels and overrides `kind`.

### 2.2 Paths inside the container

- `ro` mode: the project is mounted at its **host absolute path**, so error messages, `file:line` links and Go paths
  match the host.
- `worktree` mode: the worktree is mounted at **its own real host path**, and the main `<root>/.git` is mounted at its
  real host path (see section 5).
- The cwd is preserved relative to the root: running from `<root>/pkg/tasks` gives a container workdir of
  `<mounted root>/pkg/tasks`. If the relative dir does not exist in the worktree, fall back to the worktree root.
- `$HOME` inside the container is the host user's home path (what `--userns=keep-id` sets up), so the project mount
  nests under it as on the host.

### 2.3 Commands

```
agent-sandbox [-n NAME [--git MODE]] [--strict] [--gc] [--replace] [-- CMD ARGS...]   # main entry: ensure image, ensure running, exec
agent-sandbox init [--base IMAGE] [--caches LIST]     # scaffold .agent-sandbox/{config.toml,Containerfile}; auto-trust
agent-sandbox trust                                   # show diff of .agent-sandbox/ vs last approved snapshot, approve
agent-sandbox build [--no-cache] [--pull]             # force image build; --pull refreshes base + agent versions
agent-sandbox status [--all]                          # sandboxes for this project (or all, plus volumes): name, container ID, state, uptime, sessions, stale, git mode
agent-sandbox stop [-n NAME | --all]                  # stop now instead of waiting for idle; --all = every sandbox of this project
agent-sandbox worktree list                           # name, branch, ahead of HEAD, dirty, running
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
- `status`: sessions are the container's processes other than PID 1 and the proxy (from `podman top`). A sandbox is
  stale when it runs another agent-sandbox binary, or an image whose tag a newer build has taken.
- `init` writes a fully commented `config.toml` and a `Containerfile` with only `ARG BASE_IMAGE` / `FROM ${BASE_IMAGE}`
  (plus a commented install example in the base's package manager), then records them as trusted; it refuses if
  `.agent-sandbox/` exists. `--base` (one of the bases in section 3.3) is written to `config.toml` as `base`; without
  it `base` stays commented, so the global config or the default applies. `--caches` (comma-separated presets from
  section 3.5) is written as `caches`. Without it, init detects presets from regular files at the project root only:
  `go.mod`/`go.work` → `go`, `package.json` → `npm`, `requirements.txt`/`pyproject.toml`/`setup.py`/`setup.cfg`/
  `Pipfile` → `pip`; `--caches=` writes none. Detection is a plain `stat`, no git. With neither key set, `caches`
  stays commented. These are the only keys init uncomments.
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
     ask for `podman stop <container>`. The label is a sha256 of the `podman run` argv without the labels and the
     image, so it covers the network mode, `allow_cidrs`, `allow_domains`, `idle_timeout`, mounts and deny-list
     overlays and resources. On Linux the run argv also carries the secrets env file path; on macOS secrets are
     delivered per exec and are deliberately not part of the hash. A sandbox started under an older policy would not
     enforce the current one;
     with `--replace`, stop and remove it instead and continue as if absent (its other sessions end);
   - running with the same image ID and binary hash: use it;
   - running with a different image ID or binary hash: warn
     `sandbox runs an older image or agent-sandbox binary; 'agent-sandbox stop' to pick it up` and use it anyway;
     with `--replace`, stop and remove it and continue as if absent;
   - exited (idle exit, `_init` failure, crash): if its exit code is non-zero, print its `podman logs`; remove it and
     continue as if absent;
   - absent: ensure the project volumes exist (section 3.5), `podman run` (section 4.1), then wait for ready
     (section 4.2).
7. Release the lock. `podman exec` the command (section 4.3).
8. After the exec returns, run the post-session scan (section 7) and exit with the command's exit code.

If the container vanishes between step 6 and the exec (the idle race), retry steps 5–7 exactly once, again under a
shared prune lock.

### 2.5 Prune

`prune` removes what agent-sandbox leaves behind. Kinds, any number of them:

- `containers`: sandbox containers. Stopped ones only; `--force` also stops running ones, ending their sessions.
- `volumes`: home and cache volumes (section 3.5). Kept while any container of their project remains, so with a
  running sandbox they need `containers --force` in the same run.
- `images`: project image tags, and untagged images labelled as that project's. Base images (tagged, and untagged
  ones labelled `kind=base`, left behind by `build --pull`) only with `--base`, since every project shares them.
- `state`: the trust record (`trust/<id>/`, so the next run asks again) and the scan findings (`state/<id>/`).
- `all`: all four.

Scope: this project by default; `--orphaned` selects projects whose root no longer exists (`lstat` says it does not;
any other error counts as existing, and a root on an unmounted drive counts as gone); `--all-projects` selects every
project and works outside any project. A project's root comes from the `agent-sandbox.project` label on its
containers, volumes or project images, and is used only if it hashes to the project ID. `--orphaned` keeps
everything of a project whose root is not recorded anywhere (from before the volume label) and names those IDs.

Rules:

- Objects are listed by the `agent-sandbox=1` label (section 2.1) or, for image tags, by agent-sandbox's own
  repositories (`localhost/agent-sandbox-base`, `localhost/asb-<project-id>`), and removed one by one by name or ID. No
  `podman system prune`, `image prune` or `volume prune`, which would reach other objects.
- Nothing a container uses is removed: images whose podman container count (minus containers removed in the same
  run) is non-zero are kept, `volume rm` and `rmi` run without `--force` (`volume rm --force` would also remove the
  containers using the volume), and podman's refusal is reported as a failure.
- Worktrees (`worktrees/<id>/`) are never removed, since they may hold uncommitted work; they are listed as kept.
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
  - it is `/` or `$HOME` itself;
  - it is under `/etc`, `/usr`, `/boot`, `/proc`, `/sys`, `/dev`, `/run`, `/var/run`, `$XDG_RUNTIME_DIR` (the podman
    socket there is a full host escape, and `ro` does not stop `connect()` on a socket), `~/.ssh`, `~/.gnupg`,
    `~/.config`, `~/.local/share/containers` or the agent-sandbox data dir `~/.local/share/agent-sandbox`; on macOS
    also `~/Library`, `~/.config/container`, `$TMPDIR`, and `/Volumes` itself (section 12);
  - it is an **ancestor** of the project root or of the data dir (mounting `~/src` read-write would bypass the `.git`
    and deny-list overlays), or lies **inside** the project root (mounting `<root>/.git` separately would do the
    same);
  - the mount is read-write and `src` is a dotfile under `$HOME` or lies inside a dot-directory under `$HOME`
    (`~/.bashrc`, `~/.profile`, `~/.local/bin`, ...), or overlaps a directory on the host `$PATH` (`~/bin`);
  - it contains `:` or `,`.
- `mounts[].dst` must be absolute after `~` expansion. It must not be `/` or `$HOME` (the home volume), must not lie
  inside the project root or the agent-sandbox data dir (worktrees are mounted from there), and must neither lie inside
  nor contain `/usr/local/bin/agent-sandbox`, `/cache`, `/run/asb`, `/proc`, `/sys` or `/dev`: a mount on `/run`
  could hold a stale `/run/asb/ready` and let a session start before the network rules are applied.
- `env` must not set reserved keys: `HOME`, `PATH`, `USER`, `GIT_CONFIG_*`, `HTTP_PROXY`, `HTTPS_PROXY`,
  `http_proxy`, `https_proxy`, `NO_PROXY`, `no_proxy`, or any env var a cache preset sets.
- `allow_case_insensitive_fs` is global only; setting it in a project config is an error (macOS, section 12).

### 3.2 Secrets

`~/.config/agent-sandbox/secrets.env` (global only, must be mode 0600, otherwise refuse) is read by agent-sandbox.
On Linux it is passed to `podman run` with `--env-file`; on macOS the wrapper reads it and supplies only the exec
process environment (section 12.3). Names must match `[A-Za-z_][A-Za-z0-9_]*`; values are preserved exactly,
including spaces and `=`. Since home volumes are per project (section 3.5), this is the way to authenticate agents
once for all projects: it holds `CLAUDE_CODE_OAUTH_TOKEN` (from `claude setup-token`) or `ANTHROPIC_API_KEY`, plus
the equivalent tokens for codex and opencode. Project config cannot reference other env files. The agent can read
these tokens (section 11).

On Linux the file goes to `podman run`, so PID 1 inherits it and editing it needs a restart. On macOS the values are
read once per session start and placed only in the `container exec` child process environment; the argv carries the
key names with `--env NAME`. PID 1 and the allowlist proxy receive none and no secrets file is created. Editing the
file takes effect on the next session without restarting. Creating or deleting it likewise affects the next session.

The global-only `secrets_store` key selects the backend: `"file"` (default) or `"keychain"` (macOS only; a Linux
host or a project config setting it is an error). `internal/secrets` defines one `Store` interface (Keys, Get, Set,
Remove) with a `FileStore` and a `KeychainStore`; nothing else touches either backend. The Keychain items are
generic passwords with service `agent-sandbox`, account = the environment variable name and label
`agent-sandbox: <NAME>`; Set sends the value twice on stdin, reads it back and compares sha256. A mismatch or
read-back failure leaves the item in place and reports that it is wrong and must be recreated with setup (the old
item may be an existing correct one). With `keychain_prompt`, Set deletes the item first because `-U` does not
change an existing item's ACL; this recreates it with `-T ""`. The global-only `keychain_prompt = true` adds `-T ""` (no trusted applications): the prompt spike
showed plain Allow asks on every read, while Always Allow adds `/usr/bin/security` to the ACL and later reads are
silent. `dump-keychain` without `-d` does not show the ACL, so doctor cannot detect an item that still trusts
`/usr/bin/security`; re-running setup after enabling the option recreates the items. At session start the selected
store supplies the values in the exec process environment; a listed key that cannot be read fails the start with its
name and the fix (`agent-sandbox setup`).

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
    `worktree_copy`, the Containerfile) and ask `y/N`. On yes, update the store.
  - No TTY: exit 1 with `untrusted sandbox config; run 'agent-sandbox trust'`.
- The prompt needs a terminal on both stdin and stderr.
- `agent-sandbox trust` runs the same prompt explicitly.
- `agent-sandbox init` writes the files and records them as trusted.
- If the project has no `.agent-sandbox/`, it is implicitly trusted (only global config applies). A `config.toml`
  that appears after the check is ignored for that run.

### 3.5 Volumes and caches

All volumes are **per project** and shared only by the named sandboxes of that one project. Nothing writable is shared
between projects: a shared home would let an agent in project A plant `~/.claude/settings.json` hooks, `mcpServers` in
`~/.claude.json`, `~/.bashrc` or `~/.gitconfig` that then run in project B's sandbox, and a shared `GOCACHE` or
`GOMODCACHE` could be poisoned the same way.

- `asb-<project-id>-home`, mounted at `$HOME`. It holds agent settings, transcripts and shell history for this
  project. Agent authentication comes from `secrets.env` (section 3.2), not from logins stored in the volume.
- Home seed: if `~/.config/agent-sandbox/home/` exists (global, trusted), its contents are copied into a home volume
  when the volume is created, for example a `~/.claude.json` with onboarding completed, agent settings, or a
  `.gitconfig`. Later changes to the seed do not reach existing volumes.
- Cache presets map to per-project named volumes and env vars:
  - `go` → `asb-<project-id>-go-mod` at `/cache/go-mod` (`GOMODCACHE`), `asb-<project-id>-go-build` at
    `/cache/go-build` (`GOCACHE`)
  - `npm` → `asb-<project-id>-npm` at `/cache/npm` (`npm_config_cache`)
  - `pip` → `asb-<project-id>-pip` at `/cache/pip` (`PIP_CACHE_DIR`)
- Creation, on demand, under the container lock: `podman volume create` with the labels from section 2.1. A fresh
  volume is owned by container root under keep-id, and `:U` on the main container would chown it to `--user 0:0`
  again, so ownership is fixed by a one-shot container (verified on podman 6.1):

  ```
  podman run --rm --userns=keep-id --user <uid>:<gid> --network none
    -v <volume>:/v:U [-v <seed copy>:/seed:ro,Z] <image> sh -c '[cp -R --preserve=mode,timestamps /seed/. /v/ &&] touch /v/.agent-sandbox-volume'
  ```

  The seed is copied without `cp -a`: that would also preserve the staged copy's private `:Z` SELinux label, which
  the main container cannot read.

  The marker file matters: podman chowns a volume that is still empty to the user of the next container that mounts
  it (the main container's `--user 0:0`), which would undo `:U`. Verified on podman 6.1.

  For the seed mount, the wrapper copies the seed dir to a private temp dir first and mounts that copy with `:Z`, so
  the real config dir is never relabeled.
- Volumes outlive containers. `status --all` lists them per project; `prune volumes` removes them (section 2.5).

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
  --env-file ~/.config/agent-sandbox/secrets.env
  <image> /usr/local/bin/agent-sandbox _init --network=<mode> --idle=<dur> --uid=<host uid> [--allow-cidr ...]
```

- No `--rm`: with `--rm` the container and its logs are gone before the wrapper can print why `_init` failed.
  Exited containers are removed by the wrapper (section 2.4 step 6), and by `stop`.
- Podman sorts mounts by destination, so the home volume at `$HOME` is mounted before the project and worktree
  mounts nested under it.
- `--user 0:0` with keep-id is container root, which maps to a subuid and never to host root.
- The binary mounted into the container is a copy of the running binary (`os.Executable()`, symlinks resolved),
  staged at `~/.local/share/agent-sandbox/bin/<sha256[:16]>/agent-sandbox` and mounted `:ro,z`. The container cannot
  execute a `user_home_t` binary (it dies with SIGSEGV, verified), and relabeling the original in place would fail
  for root-owned installs such as `/usr/local/bin`. The copy is content-addressed, so a running sandbox keeps the
  binary it started with; copies of other versions older than a day are pruned. It must be built with
  `CGO_ENABLED=0`: a cgo build is dynamically linked, and `syscall.AllThreadsSyscall` (used for the privilege drop)
  always fails with `ENOTSUP` in it. The host wrapper reads the running binary's build info and refuses to start a
  sandbox from a cgo build.
- SELinux stays enforcing. The project or worktree, the main `.git` in worktree mode, and extra `mounts` get `:z`
  (a one-time relabel to `container_file_t`). Read-only overlay mounts of paths already under a `:z` mount do not need
  their own relabel. Section 3.1 lists the refused mount sources.

### 4.2 `_init` (PID 1)

1. Create `/run/asb/ready` empty (truncating any stale copy) and keep its descriptor. An empty file means "not
   ready".
2. Gather inputs from the container's network namespace: the resolver addresses in `/etc/resolv.conf`, and the
   address and prefix length of every interface other than `lo`. Pasta copies the host's addresses into the container
   with their prefix lengths (verified: the container gets `192.168.18.0/24` as a link route), so these prefixes are
   the host's on-link LAN subnets, including global IPv6 /64s. Then build and apply the nftables ruleset for the
   network mode via netlink (`github.com/google/nftables`). The image does not need `nft`.
3. In allowlist mode, start the proxy child (`agent-sandbox _proxy`) as uid/gid 65533.
4. Drop privileges permanently: setgroups([]), setresgid/setresuid to 65534, clear the permitted, effective,
   inheritable and ambient capability sets on every thread, set `PR_SET_NO_NEW_PRIVS`, then verify the result in
   `/proc/self/status` and exit non-zero on any mismatch. The bounding set stays: dropping from it needs
   `CAP_SETPCAP`, which the container does not grant, and PID 1 never execs afterwards. The agent's UID then cannot signal it, kill it,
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

3a. On macOS only (Apple container cannot mount single files), apply the guest-side read-only overlays from
   `--ro-bind=PATH` and `--ro-bind-from=SRC:DST` here, while PID 1 still has `CAP_SYS_ADMIN`, and verify each target
   is `ro` in `/proc/self/mountinfo`.

If any of steps 1 to 4 fails, exit non-zero before writing `ready`. **Never run unfiltered.**

The wrapper waits for ready by polling `podman exec <c> test -s /run/asb/ready` (non-empty, not just present) for up
to 10 s. On timeout, or if the container exits first, it prints `podman logs`, then stops and removes the container.

### 4.3 Sessions

```
podman exec [-it] --user <uid>:<gid> --workdir <mapped cwd>
  --env TERM --env COLORTERM --env LANG --env ZELLIJ
  --env <config env> --env <cache env> [--env HTTP(S)_PROXY/NO_PROXY in allowlist mode]
  --env GIT_CONFIG_COUNT=... (worktree mode, see 5.3)
  <container> <cmd...>
```

`ZELLIJ` is passed so agents detect the multiplexer (Claude Code avoids DECSTBM scroll regions under zellij); it is a
bare marker, the zellij socket is not mounted.

Exec'd processes run as the host UID with no capabilities. `no-new-privileges` blocks setuid binaries and `sudo`.

On macOS, where the runtime has no `no-new-privileges` option and no user namespace, every session is started as
`agent-sandbox _session -- CMD`: it sets `PR_SET_NO_NEW_PRIVS`, checks `/proc/self/status` (uid != 0, CapPrm/CapEff/
CapAmb == 0, NoNewPrivs == 1) and only then execs CMD, exiting 126 on any mismatch. The ready poll and `_sessions` are
short wrapper commands and skip the shim.
Wrapper-set env (proxy, `GIT_CONFIG_*`, cache vars) is passed after config `env`, and config `env` cannot set those
keys anyway (section 3.1).

### 4.4 Network modes

All modes use `--network pasta` on Linux. On macOS each sandbox has its own Apple `container` network, so sandboxes
cannot reach each other in any mode, as with pasta (section 12.5); restriction is still enforced by nftables in the
guest, in the `output` hook. The only difference is DNS: the `vmnet` profile accepts udp/tcp 53 to the network's
gateway (passed by the host) and nothing else on it, and requires the gateway in `/etc/resolv.conf` (fail closed). The
private-range, on-link and host-address rejects are the same.

- **open:** no rules. The host is reachable through `host.containers.internal` (section 11).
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
  3. accept DNS (udp/tcp 53) to pasta's DNS forwarding address only: the link-local (169.254.0.0/16) nameserver(s)
     in `/etc/resolv.conf`. Other nameservers podman lists there (for example the LAN router) are not accepted. If
     there is no link-local nameserver, `_init` fails;
  4. accept `allow_cidrs`;
  5. reject the private set, the on-link prefixes and the host addresses with ICMP admin-prohibited
     (`reject with icmpx admin-prohibited`). Reject, not drop: a drop in the output hook leaves `connect()` hanging
     until the TCP timeout (verified), so every blocked connection would stall the agent; reject fails it at once
     with "No route to host";
  6. accept everything else (chain policy).

  `host.containers.internal`, the pasta gateway and the LAN are therefore unreachable unless listed in `allow_cidrs`.
  `_init` prints the applied ruleset to `podman logs`.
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
    hosts get 403, failed upstream connections 502; denials are logged to `podman logs`. There is no TLS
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
project root, as git does), not just the effective one: over-approximating is the safe side. A configured hooks
directory that does not exist yet is created empty on the host, so it can be overlaid: host git runs whatever would
appear there. Every `include.path` and `includeIf.*.path` target from any level that resolves inside the project
is added as well, unless an entry already covers it: host git reads those files, so a writable one could set
`core.fsmonitor`, `core.pager` or an alias that runs on the host. A missing include target is created empty for the
same reason.

A deny-list path reached through a symlink (the path itself or a parent) is refused and the sandbox does not start.
A bind mount follows symlinks, so overlaying `.envrc -> ~/.ssh/id_ed25519` would expose the target inside the
sandbox, and the symlink itself could not be protected.

`readonly` from the config extends the list. Paths that do not exist are skipped. This is a known gap: the agent can
create them, and newly created files are not protected. The post-session scan (section 7) reports any deny-list path
that exists but was not overlaid, so creation is at least detected. Document the gap in the README.

### 5.3 `git = "worktree"`

**Creation** (on the host, the first time `-n NAME` starts in worktree mode):

0. Refuse worktree mode if `<root>/.git/config` sets `extensions.refStorage=reftable` (parsed in Go). With reftable,
   refs live in `.git/reftable/` and the per-path openings below cannot confine the agent to `asb/*`.
1. `git -C <root> worktree add <data>/worktrees/<project-id>/<name> -b asb/<name> HEAD`, run hardened (section 5.4).
   `<data>` is `~/.local/share/agent-sandbox`. If branch `asb/<name>` already exists, check it out instead of
   creating it.
2. Copy each `worktree_copy` entry from `<root>` into the worktree. Skip missing entries with a warning, and never
   follow symlinks out of the root. The destination side gets the same rule: an existing `asb/<name>` branch may hold
   symlinks the agent committed, so an entry whose destination is or lies under a symlink in the checkout is refused
   with a warning, and all writes go through an `os.Root` at the worktree.
3. If the main config has `extensions.worktreeConfig=true`, create an empty `.git/worktrees/<name>/config.worktree`
   so it can be overlaid read-only.

Worktree mode needs the main checkout: `<root>/.git` must be a directory. Creation runs under a per-sandbox lock so
parallel invocations do not race on `git worktree add`. The admin dir is taken from the worktree's `.git` file and
must lie directly under `<root>/.git/worktrees/`.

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

- `worktree list`: name, branch, commits ahead of host `HEAD`, dirty flag, whether a container is running.
- `worktree rm NAME`: refuses if the container is running or the worktree is dirty unless `--force`. Runs
  `git worktree remove`. Keeps branch `asb/<name>` unless `--delete-branch`.

Not in v1: syncing new host commits into an existing worktree.

### 5.4 Running host `git`

Every host `git` invocation (worktree add/list/remove, the ahead count, the dirty check, `--gc`) goes through one
helper that sets `GIT_CONFIG_NOSYSTEM=1`, `GIT_TERMINAL_PROMPT=0` and passes `-c core.hooksPath=/dev/null
-c core.fsmonitor=false`. The dirty check in particular runs inside a worktree the agent controls.

## 6. Failure handling

Fail closed, and never fall back to less isolation.

| Situation                                   | Behavior                                                                        |
|---------------------------------------------|---------------------------------------------------------------------------------|
| podman missing or < 5.0                     | hard error with the detected version                                            |
| config invalid / unknown key                | error naming file, key, reason                                                  |
| mount source refused / reserved env key     | error naming the entry and the rule it hit                                      |
| trust not approved                          | exit 1 with diff (TTY) or `run 'agent-sandbox trust'`                          |
| secrets.env has the wrong mode              | refuse with chmod hint                                                          |
| image build fails                           | stream output, exit non-zero, running container untouched                       |
| `_init` cannot apply nftables               | init exits non-zero; wrapper prints logs + `modprobe nf_tables` hint, removes container |
| no link-local nameserver in resolv.conf     | init exits non-zero (same handling as above)                                    |
| proxy exits (allowlist)                     | init exits non-zero; sessions die; next run prints logs and starts fresh        |
| ready not seen within 10 s                  | print logs, stop and remove container, exit non-zero                            |
| worktree mode on a reftable repo            | error explaining why; suggest `ro` mode                                         |
| container vanished before exec              | one retry of ensure-running + exec under the lock                               |
| worktree dir/registration mismatch          | error, suggest `git worktree prune`, delete nothing                             |
| prune: podman refuses a removal (in use)    | report it, remove the rest, exit non-zero                                       |
| post-session scan finds paths               | loud warning with paths; `--strict` refuses the next start                      |

## 7. Post-session scan

An agent can create `some/dir/.git/` with a hostile `config` (`core.fsmonitor`) or hooks. The host shell prompt
(fish runs `git` on `cd`) or the user would then run it on the host. It can likewise create a deny-list path that did
not exist when the container started (section 5.2), such as `.envrc` or `.pre-commit-config.yaml`, which is then not
protected.

- After every session exits, walk the mounted tree (project root or worktree) on the host and report:
  - every `.git` entry other than the expected top-level one. If the project had no `.git` at container start
    (root fell back to `$PWD`), a top-level `.git` is reported too. Exception: a `.git` *file* whose `gitdir:` points
    inside the protected top-level git dir (submodules, worktrees) is not reported, since what it points to is
    read-only for the agent; otherwise every repo with submodules would warn after every session;
  - every deny-list path (built-in, `core.hooksPath`, `readonly`) that exists but is not overlaid in the running
    container. The overlaid set comes from `podman inspect` of the container (this run's mount plan if it is gone);
  - every directory the walk cannot read, since it could hide a nested `.git`.
- The walk uses `lstat` and never follows symlinks. It does not descend into the top-level `.git`, and skips
  `node_modules` and `vendor`.
- Record the findings in `~/.local/share/agent-sandbox/state/<project-id>/findings` (path and reason per line).
  Findings are cumulative: recorded ones stay while their path exists, because a planted `.envrc` is overlaid
  read-only in the next sandbox and would no longer be reported, yet the host would still run it. The user clears
  them by deleting the paths or the state file.
- Print a warning listing the paths and advising the user to inspect or delete them before `cd`-ing there,
  committing, or opening the project in an editor.
- With `--strict`, or `strict = true` in config, refuse to start while that state file lists paths that still exist.

## 8. Code layout

```
cmd/agent-sandbox/main.go
internal/project     # root discovery, IDs, cwd mapping
internal/config      # TOML load/merge/validate, defaults (incl. allow_domains)
internal/trust       # hash, snapshot, diff, prompt
internal/image       # base (go:embed Containerfile per base) + project build, hashing, pruning
internal/engine      # Engine interface, shared types, CLI runner
internal/podman      # podman implementation: thin CLI wrapper, --format json
internal/applecontainer # Apple container implementation, run lowering, goldens
internal/selfbin     # stages the guest binary (Linux: the running binary; macOS: embedded linux/arm64)
internal/labels      # the podman labels on containers, volumes and images (section 2.1)
internal/prune       # prune plan from a listing (pure)
internal/mounts      # mount plan per git mode and deny-list (security-critical, pure functions)
internal/worktree    # git worktree add/list/rm, worktree_copy
internal/sandbox     # ensure-running, flock, exec, ready wait, stale detection
internal/initd       # _init: nftables, privilege drop, supervisor, reaper
internal/proxy       # _proxy: CONNECT allowlist proxy
internal/scan        # post-session scan (nested .git, unprotected deny-list paths) + state
internal/hostgit     # hardened host git runner, .git/config parser (hooksPath, includes, refStorage, worktreeConfig)
```

- Build: `CGO_ENABLED=0 go build -o dist/agent-sandbox ./cmd/agent-sandbox`.
- `internal/mounts` and the nftables ruleset builder in `internal/initd` must be pure. They take inputs and return a
  plan or ruleset struct, so golden tests can cover them without podman.

## 9. Testing

**Unit tests** (`go test ./...`):

- project root discovery (a `.git` dir, a `.git` file, none), ID hashing, cwd mapping;
- config merging, validation and mount-source refusal (including symlink tricks, ancestors of the project root and
  data dir, `$XDG_RUNTIME_DIR`, rw dotfiles under `$HOME`), reserved `env` keys;
- `.git/config` parsing: `core.hooksPath` (relative, absolute, via `[include]`), include targets inside the project, `extensions.refStorage`;
- trust hashing (order, mode and content sensitivity) and the snapshot diff;
- mount plans: golden files of the full `podman run` argv for ro and worktree mode, for each network mode;
- nftables rulesets: golden per mode, including `allow_cidrs`, on-link prefixes (IPv4 and global IPv6), resolver
  selection from a `resolv.conf` with both link-local and LAN nameservers;
- proxy host matching (exact, wildcard, IP literal, CONNECT parsing, plain HTTP);
- idle detection against a fake `/proc` tree;
- post-session scan against a fake tree: nested `.git`, missing top-level `.git`, new deny-list paths, symlink loops;
- prune plans: scopes, running containers, volumes held by containers, images in use, base images only with
  `--base`, foreign images, unknown roots, worktrees kept; replanning after confirmation.

**Integration tests** (`//go:build integration`, real runtime, run with `go test -tags integration ./test/...`):
each escape attempt must fail. The podman suite is `integration && linux`; the Apple container suite
(`test/apple_test.go`) is `integration && darwin` and covers: first session and NoNewPrivs; su/mount/kill 1/nft flush
denied; the case gate, a case-sensitive APFS disk image and the opt-in findings; restricted/allowlist/open against the
Mac's LAN, another sandbox and DNS; idle timeout, parallel invocations, sessions, stop, prune; worktree commits and
protected refs; read-only file mounts; caches, home seed and a project Containerfile. Linux behaviour is additionally
covered by the unchanged goldens and unit tests when no Linux box is available.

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

## 11. Residual risks

The README states these plainly:

- Kernel and podman escapes are out of scope (section 1).
- The agent can read the tokens in `secrets.env` or the Keychain items. In `open` and `restricted` modes it can send
  them anywhere. They are shared by all projects, so a leaked token is a leak for all of them. With
  `secrets_store = "keychain"`, the Keychain protects the items at rest only: any process running as the user can
  read them through `security` without a prompt, and the agent in the sandbox can still read the tokens.
- `allowlist` reduces exfiltration but does not stop it: the agent can send data through an allowed API, for example
  with an attacker's API key.
- `open` mode can reach the host through `host.containers.internal`, and the LAN.
- `restricted` and `allowlist` block the host's addresses as of sandbox start. An address the host gains later (a VPN
  coming up, another network) is reachable from a running sandbox until it is restarted.
- Deny-list paths that did not exist at container start are not protected; the post-session scan only detects them.
- An approved project Containerfile runs its `RUN` steps on the host with podman's default (unrestricted) build
  network. The trust prompt says so; review it like any script you run.
- The agent can change any project file, including build scripts, `Makefile`, `package.json` scripts and test code
  that the user later runs on the host. Review diffs before running project code on the host.
- Worktree mode: the agent can overwrite or delete loose objects the host has not packed yet (`--gc` closes this).
- Within one project, all named sandboxes share the home and cache volumes, so state planted by one session persists
  into later sessions of the same project.
- A session can leave a background process running, which keeps the container from going idle; `stop` ends it.
- macOS with `allow_case_insensitive_fs = true`: a protected file on a case-insensitive volume can be modified through a
  differently cased name; agent-sandbox detects this after the session, it does not prevent it.

## 12. Apple container engine (macOS)

Added 2026-11-24. Everything Linux-only in this document still applies to the podman engine; this section records what
changes on macOS, the facts it was built on, and the deliberate deviations.

### 12.1 Engine choice

macOS 26+ on Apple silicon drives Apple's `container` CLI (one lightweight VM per container). There is no
podman/Podman-Desktop path: podman machine is one shared VM that mounts all of `/Users`, so per-project isolation would
be weaker. The engine is chosen by `runtime.GOOS`; `internal/engine.Engine` is the seam, with `internal/podman` and
`internal/applecontainer` as the only implementations. The podman argv and goldens are unchanged.

Checked at startup (`engine.Check`): macOS >= 26, arm64, `container system version` >= 1.7.0 (verified against 1.7.1),
and `container system status` == running. agent-sandbox never starts the service; it prints `container system start`.

### 12.2 Verified facts (macOS 26.7.3, container CLI 1.7.1)

| Area | Fact | Consequence |
|---|---|---|
| Isolation | One VM per container; no user namespace, no seccomp, no no-new-privileges by default. In a plain container an unprivileged process can open `AF_VSOCK` sockets and call `personality(1)`. | `_init` and `_session` install podman's default seccomp profile; sessions go through `_session`; caps are dropped at the `_init` drop. |
| Caps | `--cap-drop ALL --cap-add NET_ADMIN --cap-add SETUID --cap-add SETGID --cap-add SYS_ADMIN [--cap-add DAC_OVERRIDE]` works; exec as uid 1000 gives CapEff=0 but the bounding set keeps added caps. | Without NNP a setuid-root binary could regain caps; `_session` sets NNP and verifies. |
| Namespaces | `container exec` joins PID 1's mount and pid namespaces; the container uses the VM's root net namespace. | `_init`'s binds and nftables rules apply to every session. |
| Bind mounts | Directories only; single files fail (`is not a directory`). `--mount type=bind,...,readonly` is enforced. | File-level read-only overlays are guest binds; a read-write file is bound from its shared, then detached, parent directory. |
| Ownership | virtiofs files appear 0:0; writes as any uid land on the host owned by the Mac user. Named volumes are ext4. | Guest permission checks are not the boundary; worktree git needs `safe.directory=*`. |
| In-guest binds | With SYS_ADMIN, `mount --bind F F && mount -o remount,bind,ro F` makes files read-only (EROFS). | `_init --ro-bind` / `--ro-bind-from`. |
| Case bypass | On default APFS, writing `.ENVRC` modifies the read-only-protected `.envrc` from the host or the guest; directories are safe. | The case gate and the opt-in (12.6). |
| Network | vmnet `default` = 192.168.64.0/24, gateway/DNS 192.168.64.1; containers on one network reach each other. `network create` gives a /24 from 192.168.64.0/18 with its own bridge, gateway and DNS forwarder (`x.y.z.1`); separate networks cannot reach each other, even from a root guest that readdresses itself. | One network per sandbox; the `vmnet` nftables profile with that network's gateway. |
| CLI | No `--hostname`, `--pids-limit`, `--security-opt`, `--userns`, `top`, or list `--filter`; the name is the default hostname. | `_init --hostname`; `nproc`; `_sessions`; client-side label filtering. |
| Builder | `container build` runs BuildKit in a separate builder VM (default 2 CPU / 2 GB). | The Fedora 45 base (node + agents) builds in ~150 s; no `-m` needed. |
| Exit codes | `container exec` propagates exit codes; `container list`/`inspect` do not report a stopped container's exit code; `container logs` returns PID 1's output. | `_init` ends its log with `agent-sandbox _init: exit status N`; listing reads it for stopped containers, and without it (a killed `_init`) the code is unknown and the logs are printed (section 2.4 step 6). |

### 12.3 Run lowering

`applecontainer.Lower` is pure (`Stat` injected) and turns the same `mounts.Plan` into:

- directories: `--mount type=bind,source=X,target=X[,readonly]`; volumes: `-v name:dst` (no `:z`);
- read-only files inside a host bind (project, worktree, main `.git`): guest `--ro-bind=PATH`;
- read-only files outside every host bind (a `mounts` entry such as `~/.kube/kind.yaml`): copied to
  `<data>/staged/<container>/<n>/` and mounted read-only at `/run/asb-files/<n>`, then
  `_init --ro-bind-from=/run/asb-files/<n>/<file>:<dst>`; the staging dir is cleared before each start;
- read-write files: the file's real parent directory is mounted read-write at `/run/asb-shares/<n>` (once per
  directory), then `_init --bind-from=/run/asb-shares/<n>/<file>:<dst> --detach=/run/asb-shares/<n>` binds the file and
  unmounts the share before the ready file, refusing to start if it is still mounted. Sessions see the file, not its
  siblings; the VM keeps the share for the sandbox's lifetime. A hard-linked staging copy does not work: Apple finds
  shared files by file ID, and macOS resolves a hard-linked file's ID to the name the host used last, so host access by
  the real path makes the guest's opens fail with `EACCES`;
- the staged binary's directory at `/opt/agent-sandbox/bin`, run as `/opt/agent-sandbox/bin/agent-sandbox`.

Run flags: `run -d --name asb-<id>-<name> <labels> --cap-drop ALL --cap-add NET_ADMIN --cap-add SETUID --cap-add
SETGID --cap-add SYS_ADMIN --cap-add DAC_OVERRIDE --memory M --cpus C --ulimit nproc=P --network asb-<id>-<name>
<mounts> <image> /opt/agent-sandbox/bin/agent-sandbox _init --network=… --net-profile=vmnet --hostname=asb-<dir>
--vmnet-gateway=<gw> … [--ro-bind…] [--bind-from… --detach…]`. No secrets are passed to `container run`. File
mounts are staged only when a container is about to start (`Sandbox.Stage`), after a previous one and its staged
files are removed.

`DAC_OVERRIDE` is kept only until the drop: `_init` must create the parent of a read-only file mount in the
session-owned home volume (for example `~/.kube`) as root, and root without it is subject to the volume's permissions.
It does not survive into sessions.

Sessions: `container exec -i [-t] --uid U --gid G --workdir W [--env NAME]... <env> <c> /opt/agent-sandbox/bin/agent-sandbox _session --
CMD`. The secret values are in the exec CLI process environment only; the argv carries their names. A retry reuses
the same in-memory values; no file is created. `HOME` is passed explicitly (Apple exec has no passwd entry for the host uid); in worktree mode
`safe.directory=*` is added because virtiofs files appear root-owned. The home volume is initialized by a one-shot
container running as root with `CAP_CHOWN`: the marker is written before `chown -R U:G /v`, because a fresh volume is
root-owned and the session uid cannot write it. (The plan's `--uid U` one-shot cannot work; verified.)

The policy hash (`ConfigHash`) is the sha256 of the lowered argv without labels, image and `--host-addr`, so it
covers network, mounts, resources and the `_init` flags. Secrets are not part of the run argv or the hash, so
editing them does not make a running sandbox stale. Labels are the same constants as podman.

### 12.4 `_init` and the session shim

`_init` is unchanged for Linux. On macOS (`--net-profile=vmnet`) it first sets the hostname (which the profile refuses
without `CAP_SYS_ADMIN`) and installs podman's default seccomp profile, so the rest of setup, the allowlist proxy and
every child run under it, as under podman. It then applies `--bind-from` and `--detach` (verifying the shares are gone)
and `--ro-bind`/`--ro-bind-from` after nftables and before the privilege drop, and verifies every read-only target has
`ro` in `/proc/self/mountinfo`; any failure exits before `/run/asb/ready`. Its last log line is `agent-sandbox _init:
exit status N`. `_session` is the no-new-privileges replacement (section 4.3): on the thread that execs it sets
`no_new_privs`, installs the same filter with `SECCOMP_FILTER_FLAG_TSYNC`, and requires `Seccomp: 2` in
`/proc/self/status`.

The filter (`internal/seccomp`) compiles the embedded profile (containers/container-libs
`common/pkg/seccomp/seccomp.json` at `common/v0.70.0`, as podman 6.2.1 uses) for arm64. Includes and excludes are
evaluated for `SandboxCaps`, podman's `--cap-add` set; where rules overlap the more restrictive wins, as in libseccomp
(errno rules before allow rules); a foreign architecture is killed and unknown syscalls get `ENOSYS`. Syscall numbers
are generated from `golang.org/x/sys`. `_sessions` prints
`initd.CountSessions("/proc", …)` minus its own pid and the allowlist proxy (by uid); Apple has no `top`, so `status`
uses it.

### 12.5 Network (vmnet profile)

`NetInputs.Profile` is `pasta` (Linux) or `vmnet`. For `vmnet`, `dnsForwarders` accepts only `NetInputs.Gateway`
(`--vmnet-gateway`, from `container network inspect`) and fails closed if it is missing, not IPv4 or absent from
`/etc/resolv.conf`. Rule order is unchanged: lo, NDP, DNS (to the gateway only), allow_cidrs,
the private set, on-link prefixes and host addresses, then accept. Goldens: `restricted-vmnet`, `allowlist-vmnet`
(gateway 192.168.64.1) and `restricted-vmnet-own-network`.

Each sandbox's network is named after its container and carries `labels.Network`. `run` ensures it before lowering
(creating it if missing, tolerating a parallel create) and passes its gateway to `_init`; a replaced container reuses
it, so the gateway and config hash stay the same. `stop` removes it after the container; `prune` removes it with its
container, or when its container is gone (`prune.Network`, after containers). Networks without `--subnet` take /24s from
vmnet's 192.168.64.0/18 pool (64, `default` included); creating one beyond that makes Apple's network helper hang, so
`EnsureNetwork` refuses at 64 and every `container network` call has a 15 s timeout whose error names the `launchctl
bootout` fix. `container network prune` (global) is never used.
Measured: macOS vmnet accepts a TCP connection to the gateway's non-DNS ports and closes it before the host listener sees
it, so that case does not distinguish `open` from `restricted`; LAN addresses and other containers do.

### 12.6 Case-insensitive volumes

Default APFS is case-insensitive; the dentry of `.envrc` is the same for `.ENVRC`, so neither a host nor a guest
read-only bind stops the write (also reproducible under podman machine). agent-sandbox refuses to start when the
project, worktree, main `.git` or a read-write `mounts` source is on such a volume, unless the global-only
`allow_case_insensitive_fs = true` is set. With the opt-in, the first run records a persisted baseline
(`state/<project>/case-baseline`) of sha256+mode for every existing regular file in the resolved deny-list;
`scan.Compare` reports changes against it, and `scan` matches deny-list components with `EqualFold` so a planted
`.ENVRC` is reported. A clean session replaces the baseline. If a run reported a protected-file change, the baseline
records that; deleting the findings file after reviewing is the user's acceptance, and the next startup snapshots the
current files as the new baseline. A change made after a clean session (by a background process, another session or
the host) is still reported. `fspath.CaseSensitive` uses `pathconf(_PC_CASE_SENSITIVE)` (no cgo; the constant is 11) and
falls back to a read-only case-swapped name probe. The README documents `diskutil apfs addVolume … "Case-sensitive
APFS" Code` and the residual risk.

### 12.7 Spike results

1. Nested mounts: a home volume at `/Users/<u>` plus a project bind below it work in either flag order; no depth sorting.
   Reusing the same volume immediately after stopping a container once produced a transient VZ "storage device
   attachment is invalid"; a retry worked.
2. Images: `image inspect`/`image list --format json` expose a stable manifest-list digest as `id` and keep build labels.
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

Unit tests cover the lowering goldens (`run-ro`, `run-worktree`, `exec-tty`), the vmnet rulesets, `_session` status
checking, the seccomp filter's decisions (run in a small BPF interpreter), network create/remove/prune planning, the
exit marker, `_sessions`, selfbin byte staging, staged copies, the case gate, the persisted case baseline and the scan
changes. The darwin integration suite is listed in section 9. The Linux goldens are frozen; new behaviour has new
goldens.

For this macOS change the Linux integration suite was not re-run on a podman host. Linux behaviour is covered by the
byte-identical goldens, the Linux unit tests (run in a `golang:1.27` container on Linux/arm64), and `GOOS=linux`
compile/vet; run `make integration` on a Linux host to repeat the escape tests there.

## 13. First-time setup (macOS)

`agent-sandbox doctor` and `agent-sandbox setup` are macOS-only. On Linux they print
`not supported on Linux yet` and exit 2. They share the runtime probes, so the checks and the flow cannot disagree.

### 13.1 `doctor`

Read-only: no network calls, no writes, secrets by name only. Checks, in order:

- macOS 26+ on arm64;
- `container` on PATH, version 1.7.0+;
- the `container` service, kernel and embedded guest binary;
- the global config parses and validates;
- the selected `secrets_store` (`file` or `keychain`) is shown with its key names; `secrets.env` exists, is regular
  and mode 0600 when the file store is selected, and at least one agent credential is present
  (`CLAUDE_CODE_OAUTH_TOKEN`, `ANTHROPIC_API_KEY` or `OPENCODE_API_KEY`); a wrong mode warns with
  `chmod 600 <the actual path>`, including under `AGENT_SANDBOX_CONFIG_DIR`; each listed key is read (length only)
  and a key that cannot be read is named; keys in the unselected store trigger a warning;
- host `claude` / `opencode` on PATH (informational);
- the base image is built;
- the current directory is a git project, and whether it is on a case-sensitive volume;
- case-sensitive APFS volumes mounted under `/Volumes`; none is OK when the home volume is case-sensitive or
  `allow_case_insensitive_fs` is set, and a warning otherwise (a volume-scan error is also a warning);
- the home seed has the Claude onboarding keys and, unless permission defaults were declined, the agents' permissive
  defaults.

The output is a `✓`/`!`/`✗` table with a one-line fix. Warnings exit 0; any failure exits 1. The runtime probes are
injected (`internal/doctor.Probes`), so the checks are unit-testable without a Mac.

### 13.2 `setup` flow

Without a TTY both stdin and stdout, `setup` refuses: a secret is never read from a pipe. Steps:

1. **Runtime.** Doctor's blocking failures print their fixes and stop. If only the `container` service is stopped,
   setup offers to start it (warning that the first start may download a ~200 MB kernel), runs
   `container system start` with inherited stdio, and re-probes. A missing kernel is not blocking while the service
   is stopped: the first start offers to install it, and setup re-runs the checks afterwards.
2. **Case sensitivity.** Detect the home volume and case-sensitive APFS volumes under `/Volumes`. If the home is
   case-sensitive or `allow_case_insensitive_fs` is set, print one ✓. Otherwise explain that `.ENVRC`/`.envrc` are
   the same file, the opt-in reports such changes after the session rather than blocking them, and a case-sensitive
   APFS volume shares free space and keeps protection. Find the boot APFS container first; if that fails, print why
   and omit the create choice for this pass. The menu loops until a choice completes or skip:
   - create (only when no case-sensitive volume exists): ask for a name defaulting to `Code`; reject empty-after-retry,
     names containing `/`, `:` or a newline, names starting with `.`, and existing `/Volumes/<name>` with a printed
     reason and ask again. Then show the shell-quoted exact `diskutil apfs addVolume ...` command, confirm (default
     No), run it, and verify the mount is case-sensitive. A failed command prints the error, the exact command and a
     manual-run hint; "Re-check now?" (default Yes) continues on a mounted case-sensitive volume, otherwise the menu
     returns. A volume that exists but is not case-sensitive is reported and never deleted. Accepting a creation tells
     the user to move or clone projects there;
   - use an existing case-sensitive volume (list it; change nothing);
   - allow the disk (write and show the opt-in diff);
   - skip with a warning that runs are refused until one of the above is done.

   Shell quoting: names made only of `[A-Za-z0-9._-]` stay bare; otherwise single-quote them, with `'` written as
   `'\''`. The undo is `diskutil apfs deleteVolume /Volumes/<quoted name>` once the volume is empty (it erases it).
   The add argv passes the raw name as one argument. A new volume is a separate volume for Spotlight and Time
   Machine (Time Machine includes it by default); the user moves projects.
3. **Permissive mode.** `Run agents in permissive mode inside the sandbox?` (default yes) selects which keys the home
   seed gets. It never adds flags or aliases; the seed does the work.
4. **Secrets backend.** `Store agent keys in the macOS Keychain (recommended) or in ~/.config/agent-sandbox/secrets.env?`
   writes `secrets_store` with the editor in 13.5; `keychain_prompt = true` (global only) makes each Keychain read ask
   for Allow. Choosing the Keychain migrates every key already in `secrets.env`
   (Set and sha256 read-back, then remove the line; delete the file when no keys remain); choosing the file migrates
   Keychain items back. The following steps use the selected Store.
5. **Claude Pro.** Explains that the token is readable by the agent. Runs host `claude setup-token` with captured
   stdout/stderr, extracts the token and writes it without displaying it; a hidden paste is the fallback when the host
   tool is missing or returns no token. A prefix check (`sk-ant-oat01-`) only warns.
6. **OpenCode Go.** The version-aware import in 13.3, or a hidden paste. Unknown formats never guess.
7. **Default agent and network.** Choose `claude`, `opencode` or `none` (bash), then offer `network = "allowlist"`.
   The config editor in 13.5 writes a plain `command`; no permission flags.
8. **Base image.** An existing base image is reported. Otherwise setup offers `agent-sandbox build` (about 3
   minutes), and the returned tag is used for verification.
9. **Existing projects.** `ListVolumes` with the managed label groups project roots. If any exist, setup warns that
   the home seed reaches only new home volumes and prints `cd <project> && agent-sandbox prune volumes` for each.
   It never prunes.
10. **Verify keys.** 13.4, then the summary: every path, backend and key name written, how to undo it, a note that
   Claude project trust is not seeded (the first interactive `claude` asks once), and `cd <project> && agent-sandbox`.

Re-runs are idempotent: an existing key shows `set` (name only) and asks keep / replace / remove; existing config
values are shown before a replacement.

### 13.3 Secrets, the store and the OpenCode import

`internal/secrets` defines a `Store` (Keys, Get, Set, Remove) with a `FileStore` and a `KeychainStore`; nothing else
touches either backend. The global-only `secrets_store` key selects `"file"` (default) or `"keychain"` (an error on
Linux and in a project config). The `FileStore` writes `secrets.env` atomically with mode 0600, keeps other lines and
comments, and refuses symlinks. Setup never passes a value in argv, never logs one and never prints one; error
messages name keys only.

`KeychainStore` uses `/usr/bin/security` by absolute path only. Items are generic passwords with service
`agent-sandbox`, account = the environment variable name, and label `agent-sandbox: <NAME>`. Set runs
`add-generic-password -U -s agent-sandbox -a NAME -l LABEL -w` with the value on stdin twice (`v\nv\n`), then reads
it back and compares sha256; a mismatch deletes the item and fails. (Given the value once, `security` stores an empty
item with exit 0; verified.) Get runs `find-generic-password -s ... -a ... -w` and trims one trailing newline. Keys
parses `security dump-keychain` (no `-d`) for service `agent-sandbox` and collects the `acct` values. Remove runs
`delete-generic-password`; a not-found item is not an error. Values never appear in argv.

At session start the selected store supplies the values in the exec process environment (section 12.3); with
`keychain`, each key is read with Get. A listed key that is missing or unreadable fails the start with its name and
the fix (`agent-sandbox setup`); the wrapper never starts silently without it. Setup's Claude/OpenCode steps and verification
write and read through the selected store, and the summary names the backend and the Keychain delete command as the
undo.

`claude setup-token` normally prints the token, so setup captures stdout/stderr instead of inheriting them, extracts
the first `sk-ant-oat01-[A-Za-z0-9._-]+`, and passes it straight to `secrets.Set`. Only a success line is printed.
The capture is bounded at five minutes; the hidden paste remains for a host without `claude`, a timeout, or a failed
capture.

The OpenCode import (`internal/setup/opencode.go`) is version-aware because a v1 `auth.json` can survive an upgrade
with an older key:

1. Locate with `opencode debug paths` (10 s) and parse `data`/`db`, or use `~/.local/share/opencode/`. Refuse paths
   containing `?`/`#`, symlinks, non-regular files and files not owned by the user.
2. Read metadata only: `/usr/bin/sqlite3` by absolute path, `-readonly -json "file:<db>?mode=ro"`, and the constant
   query for `integration_id = 'opencode-go' AND active = 1` (newest `time_updated`), returning `time_updated`,
   `json_extract(value,'$.type')` and `length(json_extract(value,'$.key'))`. v2 expects `type = "key"`; v1
   `auth.json` expects `type = "api"`. Anything else is an unknown format.
3. `chooseSource` prefers v2. If both exist, it notes that an older v1 key was ignored; it never reads both keys to
   compare them.
4. The import prompt defaults to No and explains that the key is copied to `secrets.env`, where every sandbox can
   read it; a dedicated console key is safer.
5. Only after yes, run the constant key query (or read the v1 key) and pass the value to `secrets.Set`. On any
   failure, print the reason without the value and fall back to the hidden paste.

Tests assert no key in argv or output, no key query on No, the absolute/read-only sqlite3 invocation, and the v2/v1
choice. A darwin test creates a real temp database and `auth.json` (skipped if `/usr/bin/sqlite3` is missing).

`setup` reads another tool's credential store only here. It is read-only, metadata comes first, the key only after an
explicit yes, and only the one `opencode-go` credential is taken.

### 13.4 Key verification

After an explicit `Verify your keys now?` (default yes; the prompt mentions an imported key), setup runs one request
per configured agent, sequentially:

```
container run -d --name agent-sandbox-verify-<agent>-<nsec> \
  --network default <base image> sh -c "sleep 3600"
container exec --env <NAME> agent-sandbox-verify-<agent>-<nsec> \
  claude -p "Reply with OK"   # or: opencode run "Reply with OK"
```

Each verification run gets only its own agent's key from the selected Store, passed by name with `--env <NAME>` and
only in the exec process environment. The throwaway container is deleted when the run returns.

Setup verifies the credentials it manages: `CLAUDE_CODE_OAUTH_TOKEN` and `OPENCODE_API_KEY`. Doctor still reports
`ANTHROPIC_API_KEY` as a credential, but setup does not verify or remove it.

It is a one-off: no project mount, no home volume, no `_init`, no project sandbox path. The 60 s timeout kills the
CLI; a failed or timed-out run is removed by name. The allowlist proxy is part of `_init` and needs a sandbox plan,
so this fixed-command container uses the runtime's default network; it mounts no project content, and the command is
not user-controlled. Do not reuse this path for anything else.

Outcomes:

- success: `✓`;
- auth error (`401`, `unauthorized`, `invalid api key`, `reconnect OpenCode Console`, ...): say the key was rejected
  (expired or revoked) and point at `claude setup-token` or the OpenCode console; for a key imported from the host
  login, say so and suggest logging in to OpenCode again or pasting a new key; offer paste again / keep / remove, at
  most three attempts;
- OpenCode key valid but not entitled to Go: say exactly that and keep it;
- network or other error: print a short reason, keep the key and suggest `agent-sandbox doctor`;
- no base image: skip with `agent-sandbox build` and run setup again.

`opencode models` is never used as verification: it succeeds with an expired key. Raw agent output is never printed
(it may contain a key); only the fixed classification is.

### 13.5 Config edits, volumes, summary

The global config editor creates a missing file from a short header, appends a missing top-level key before the first
table, replaces only the one line after showing the old and new values, keeps an inline comment, and removes a key
when `none` is chosen. A multiline value or several lines for the key is ambiguous: it refuses and prints the line to
edit by hand. Unrelated lines are never reformatted. The candidate text is written to a temp file and passed through
`config.Load` first; only then is it renamed over the original.

Existing project volumes are found by the `agent-sandbox` label and grouped by `agent-sandbox.project`. The warning
is informational; pruning stays a separate, explicit command.

The summary lists only what this run wrote (paths and key names), an undo for each, and the next command. It never
contains a value.

### 13.6 Home seed and permissive mode

`SeedClaude` merges `hasCompletedOnboarding`, `hasSeenAutoDefaultNotice`, `hasSeenAutoDefaultNudge` and
`hasResetAutoModeOptInForDefaultOffer` into `.claude.json`, and `theme: "auto"` plus, when permissive, `permissions.defaultMode: "bypassPermissions"` and
`skipDangerousModePermissionPrompt: true` into `.claude/settings.json`. When declined, it writes
`defaultMode: "default"` and `skipDangerousModePermissionPrompt: false`, so a later decline revokes an earlier
permissive seed. `SeedOpenCode` writes the v2 `permissions` array (`action`/`resource`/`effect`) with an allow-all
rule and explicit `.env` reads, or an empty array when declined. The merge keeps existing keys and arrays are
replaced; writes are atomic and mode 0600. No project trust entries are written: Claude's trust is
per absolute project path, the first interactive `claude` asks once, and `claude -p` never asks. The seed holds no
secrets.

### 13.7 Testing and spike results

Unit tests inject a fake Prompter, case probes, command runner, output runner and engine/verifier, and cover every
verification outcome, the config goldens (create, append, replace, ambiguous), the volume warning, store selection,
the Keychain stdin/read-back/parse rules, the case-sensitivity choices (create/use/opt-in/skip, name checks and the
exact command), the diskutil plist parser and the summary. Darwin integration tests run `setup` with fake tokens against
an isolated `AGENT_SANDBOX_CONFIG_DIR`, then start a sandbox and assert the seeded Claude/OpenCode files. A darwin
Keychain test uses a random `agent-sandbox-test-*` service, and an Apple integration test uses a dummy
`ASB_TEST_KEY` in the real service, removes it, and asserts the session sees it and the container files do not
persist it. The real interactive runs used the isolated `~/.asb-setup-demo` config.

Spikes on 2026-11-24 (macOS 26, Apple container 1.7.1, OpenCode v2.3.2, Claude Code 2.1.323):

- allowlist works for both agents (`claude -p` and `opencode run` returned `OK`); no built-in domain was missing;
- OpenCode with only `OPENCODE_API_KEY` starts without prompts, its background service runs as the session user, the
  model IDs are `opencode-go/<model>`, and the v2 `permissions` array auto-approves a tool call without `--auto`;
- the host's v2 key (2026-10-18) is newer than the v1 `auth.json` key (2026-09-22); importing v2 and ignoring v1 is
  correct;
- `claude setup-token` prints the token once; capturing it without displaying it works, and `claude -p` never asks
  for project trust.
