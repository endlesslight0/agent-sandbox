# 9. macOS notes (Apple container)

The runtime is chosen by OS: podman on Linux, Apple `container` on macOS. There is no podman path on macOS. Commands
and config are the same; this chapter lists the differences. Full detail in
[spec section 12](../specs/2026-11-12-agent-sandbox-design.md#12-apple-container-engine-macos).

## Setup

macOS 26+, Apple silicon, `container` 1.8.0+:

```sh
brew install container
container system start        # agent-sandbox never starts the service
agent-sandbox status --all    # prints the hint if the service is down
```

Build the tool with `make install` so the Linux guest binary is embedded. Keep projects under `$HOME`, not `$TMPDIR`.

## Differences

- **One VM per sandbox.** There is no shared VM mounting all of `$HOME`.
- **Hardening is done by agent-sandbox.** Apple applies no seccomp, user namespace or `no-new-privileges`, so `_init`
  installs podman's default seccomp profile and every session goes through the `_session` shim, which sets
  `no_new_privs`, installs the filter and verifies uid/gid/capabilities before exec.
- **Directories only.** Single files cannot be mounted. Read-only project files use `--read-only-path`; read-write
  single-file mounts work only if the file's folder could itself be mounted read-write (the folder is shared with the VM
  while it runs; `_init` binds the file and detaches the folder before sessions). `~/todo.txt` or `~/.gitconfig` is
  refused: put the file in a folder of its own, like `~/notes/todo.txt`.
- **Per-sandbox network.** Each sandbox gets its own network; sandboxes cannot reach each other. The Mac is the gateway
  `x.y.z.1` and the only accepted DNS server in `restricted`/`allowlist`. At most 63 networks can exist; run
  `agent-sandbox prune` if you hit the limit.
- **Host-directory volumes.** Home and cache state live in `~/.local/share/agent-sandbox/volumes/<project-id>/` and are
  shared by all sandboxes of a project (concurrently). Old named volumes migrate automatically on first use; migration
  refuses while any sandbox container of the project exists (stop and prune containers first).
- **Hostname** is `asb-<project directory>`, set by `_init`.
- **`resources.cpus`** must be a whole number; `resources.pids` maps to `nproc`.
- **Container IDs** are names (`asb-<project-id>-<name>`), shown in full by `status`.

## Case-insensitive APFS

The default APFS volume treats `.ENVRC` and `.envrc` as the same file, so a differently cased write could modify a
protected file. agent-sandbox refuses to start when the project, worktree, main `.git` or a read-write mount source is
on such a volume. Choose one:

1. Keep projects on a case-sensitive volume:
   ```sh
   diskutil apfs addVolume <container-disk> "Case-sensitive APFS" Code
   ```
   Keep each project in a folder on it, not at its root. Worktrees then go to `.agent-sandbox-worktrees` at that
   volume's root.
2. Opt in, globally only, in `~/.config/agent-sandbox/config.toml`:
   ```toml
   allow_case_insensitive_fs = true
   ```
   Protected files are hashed before each session and changes reported afterwards. This is detection, not prevention.
   Deleting the findings file after review accepts the current state as the baseline. `--strict` blocks until you do.

## Builder wedge

If `container build` hangs (logs repeat `reset healthcheck failure`), interrupt it, run `container builder delete` and
retry. agent-sandbox does not delete the builder, since that drops its cache.
