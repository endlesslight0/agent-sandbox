# 4. Configuration

## Files and merging

| File | Role |
|---|---|
| `~/.config/agent-sandbox/config.toml` | global; always trusted; never visible in the sandbox |
| `<root>/.agent-sandbox/config.toml` | project; gated by [trust](#trust) |
| `~/.config/agent-sandbox/secrets.env` | global secrets, see [chapter 7](07-credentials.md) |
| `~/.config/agent-sandbox/home/` | optional home seed, copied into each *new* home volume once |
| `~/.config/agent-sandbox/base/<distro>/Containerfile` | replaces a built-in base image |

Merging: project scalars override global ones; lists are concatenated and deduplicated; maps merge with the project key
winning. Unknown keys are errors. The project config is always read from the host root (from the approved snapshot),
never from a worktree's copy.

Directories follow `XDG_CONFIG_HOME`/`XDG_DATA_HOME`. `AGENT_SANDBOX_CONFIG_DIR` and `AGENT_SANDBOX_DATA_DIR`
override only agent-sandbox's own directories (the tests use them).

## Keys

```toml
base          = "fedora:45"         # fedora:45 (default) | debian:12 | ubuntu:26.04 | alpine:3
command       = ["claude"]          # default command; bash -l if unset
network       = "restricted"        # restricted (default) | open | allowlist
allow_cidrs   = []                  # restricted/allowlist: extra reachable private CIDRs / host IPs
allow_domains = []                  # allowlist mode, on top of built-in agent endpoints
git           = "ro"                # ro (default) | worktree
idle_timeout  = "10m"
readonly      = []                  # extra read-only paths, project-relative
worktree_copy = []                  # worktree mode: untracked files copied into a new worktree
env           = {}                  # extra session environment (non-secret!)
profile       = "claude"            # keychain credential profile; "" for none
mounts        = []                  # [{ src = "~/.kube/kind.yaml", dst = "~/.kube/config", ro = true }]
caches        = ["go"]              # go | npm | pip
resources     = { memory = "8g", cpus = 4, pids = 4096 }
strict        = false               # refuse to start while scan findings are unresolved
# git_user_name  = "Jane Doe"       # worktree commit identity; default "agent-sandbox (<name>)"
# git_user_email = "jane@example.com" # default "agent-sandbox@localhost"
```

`allow_case_insensitive_fs` is **global only** (macOS, [chapter 9](09-macos.md#case-insensitive-apfs)); setting it in
a project config is an error.

### `env`

Keys match `[A-Za-z_][A-Za-z0-9_]*`. Refused because the wrapper sets them: `HOME`, `PATH`, `USER`, `HTTP_PROXY`,
`HTTPS_PROXY`, `http_proxy`, `https_proxy`, `NO_PROXY`, `no_proxy`, any `GIT_CONFIG*`, and the cache variables
(`GOMODCACHE`, `GOCACHE`, `npm_config_cache`, `PIP_CACHE_DIR`). `env` is committed with the repository and shown in the
trust prompt: do not put secrets in it.

Sessions also get `TERM`, `COLORTERM`, `LANG`, `ZELLIJ` passed through, and `DISABLE_TELEMETRY=1` and
`CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`. Config `env` may override those.

### `resources`

`memory` like `8g` or `512m`; `cpus` and `pids` positive. On macOS `cpus` must be a whole number, and `pids` becomes
`--ulimit nproc`.

### `mounts`

Extra host paths into the sandbox. `ro = true` for read-only. Validation is strict because a mount can undo the
sandbox. `src` is resolved (`~` expanded, symlinks followed) and refused when it:

- is `/` or `$HOME`, or contains `$HOME` or any protected path;
- is under or contains `/etc`, `/usr`, `/boot`, `/proc`, `/sys`, `/dev`, `/run`, `/var/run`, `$XDG_RUNTIME_DIR`
  (the podman socket is a host escape), `~/.ssh`, `~/.gnupg`, `~/.config`, podman's storage, or the agent-sandbox data
  dir (macOS also `~/Library` and `$TMPDIR`);
- on macOS, is `/Volumes`, `/System`, `/System/Volumes` or `/System/Volumes/Data` itself, or a `/.vol` path. A
  directory on another volume, such as `/Volumes/Code/shared`, is allowed;
- is an ancestor of the project root or lies inside it;
- is read-write and a dotfile under `$HOME`, inside a dot-directory under `$HOME`, or overlaps a `$PATH` directory;
- contains `:` or `,` (macOS also `=`).

`dst` must be absolute after `~` expansion, not `/` or `$HOME`, not inside the project, and not touch reserved guest
paths (`/usr/local/bin/agent-sandbox`, `/cache`, `/run/asb`, `/proc`, `/sys`, `/dev`; macOS also
`/opt/agent-sandbox/bin`, `/run/asb-files`, `/run/asb-shares`).

For credentials a project needs besides agent tokens (kubeconfig, registry token), prefer a read-only mount scoped to
that project.

### `caches`

Per-project cache volumes, never shared across projects:

| Preset | Mount | Variable |
|---|---|---|
| `go` | `/cache/go-mod`, `/cache/go-build` | `GOMODCACHE`, `GOCACHE` |
| `npm` | `/cache/npm` | `npm_config_cache` |
| `pip` | `/cache/pip` | `PIP_CACHE_DIR` |

### Home state

The home volume (podman named volume on Linux, host directory under `~/.local/share/agent-sandbox/volumes/<id>/` on
macOS) holds agent settings and history for the project. If `~/.config/agent-sandbox/home/` exists, its contents seed a
newly created home; later changes to the seed do not reach existing homes.

## Images

- **Base image**: one of four distros, embedded in the binary, tagged `localhost/agent-sandbox-base:<hash>`. To
  customize, put a `Containerfile` (and its build context) at `~/.config/agent-sandbox/base/<distro>/`. The old
  `base/Containerfile` location is refused with an error. The agents need Node.js >= 22.19; the build does not check it, so
  make sure a custom base provides it.
- **Project image**: built only if `.agent-sandbox/Containerfile` exists. Its final stage must be `FROM ${BASE_IMAGE}`;
  anything else is refused. The build context is the *approved snapshot* of `.agent-sandbox/`, not the live directory or
  the repo. Tag `localhost/asb-<project-id>:<hash>`. Without a Containerfile the base image runs directly.
- `RUN` steps execute on the host with an unrestricted build network. Review the Containerfile like any script.
- A failed build streams output, exits non-zero and leaves a running sandbox untouched.

## Trust

`.agent-sandbox/` is copied to a staging directory; the diff, approval and image build all use that copy. Only regular
files and directories are allowed (symlinks are refused). The trust hash covers every file's path, mode and content.

When the hash is new or changed:

- on a terminal: a unified diff, a summary of the security-relevant settings (`network`, `allow_cidrs`,
  `allow_domains`, `git`, `mounts`, `readonly`, `env`, `worktree_copy`, `profile`, the Containerfile, and the
  global `allow_case_insensitive_fs`) and a `y/N` question;
- without a terminal: exit 1 with `untrusted sandbox config; run 'agent-sandbox trust'`.

A project with no `.agent-sandbox/` is implicitly trusted (only global config applies). `init` auto-trusts what it
writes. `prune state` removes the approval so the next run asks again.

## Validation errors

Config problems name the file, key and reason. Reserved env keys and refused mount sources name the entry and the rule
they hit.
