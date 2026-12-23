# 11. Security model and residual risks

agent-sandbox narrows what an agent can do; it does not make running one risk-free. This chapter summarizes the
layers and what remains. The authoritative list is spec section 11 and the README.

## Layers

- **Isolation**: rootless podman with user namespaces, seccomp, SELinux (Linux); a VM per sandbox plus podman's seccomp
  profile and the `_session` shim (macOS). Capabilities are dropped, `no-new-privileges` is on, sessions run as your uid.
- **Filesystem**: only the project, the project's own home/caches and your explicit `mounts`. Mount sources that could
  undo the sandbox are refused. A read-only deny-list protects files the host would run.
- **Network**: nftables rules applied by PID 1 before any session, which then drops all privileges and cannot be
  signalled by sessions.
- **Trust**: project config and Containerfile are approved by diff; the approved snapshot is what is used.
- **Detection**: post-session scan for planted `.git` directories and unprotected deny-list paths.
- **Host git hardening**: host `git` only runs with system config, hooks and fsmonitor disabled and `GIT_*` stripped,
  and never for project discovery.

## Residual risks

- Kernel and runtime escapes are out of scope.
- **Secrets are readable by the agent.** `secrets.env` values are in the container environment (visible via
  `podman inspect`/`container inspect`) and shared by all projects. A profile's values are readable by its session; they
  live in the host `exec` process environment while it runs and in the keychain, which any process of your user can read.
  On Linux, podman may record an exec session's environment in its state while it runs. In `open` and `restricted`
  modes the agent can send them anywhere. Use narrow, revocable tokens.
- `allowlist` reduces but does not stop exfiltration (e.g. via an allowed API with an attacker's key).
- `open` reaches the host and LAN.
- Host addresses gained after the sandbox started are not blocked until restart.
- Deny-list paths that did not exist at start are unprotected; the scan only detects them.
- An approved Containerfile's `RUN` steps run on the host with an unrestricted build network. Review it.
- **The agent can change any project file**, including `Makefile`, `package.json` scripts and tests you later run on the
  host. Review diffs before running project code on the host.
- Worktree mode: loose objects the host has not packed can be overwritten or deleted (`--gc` closes this).
- Named sandboxes of one project share home and cache state, so planted state persists across that project's sessions
  (never across projects).
- In `ro` mode, a running sandbox's agent could race the symlink checks of another sandbox of the same project that is
  starting. Stop others first if this matters.
- A background process keeps the sandbox from going idle.
- macOS: case-insensitive volumes with the opt-in (detection only); path-based bind TOCTOU window; a startup window
  before `_init` installs ancestor locks for read-only overlays.

## Practical hygiene

- Read the trust diff for any repository you did not write.
- Prefer `restricted` or `allowlist`; add only the CIDRs and domains you need.
- Prefer `worktree` mode for unattended work and review the `asb/<name>` branch.
- Act on post-session warnings before `cd`-ing into flagged paths or opening an editor.
- Use scoped tokens, and rotate them if an agent may have seen a compromised input.
