# AGENTS.md

`agent-sandbox` is a Go CLI that runs AI coding agents in a per-project sandbox. On Linux the engine is rootless
podman; on macOS (26+, Apple silicon) it is Apple `container`, one lightweight VM per sandbox. The adversary is the
agent: a change that weakens isolation is a bug even if the tests pass.

## Source of truth

- `docs/specs/2026-11-12-agent-sandbox-design.md` is the approved design. Package comments cite it as `(spec 4.4)`;
  keep comments and the spec in sync when behavior changes. Section 12 covers the Apple container engine.
- `README.md` is the user-facing contract: CLI, config keys, residual risks.
- `cmd/agent-sandbox/main.go` is the CLI; `internal/app` wires the commands. `_init` (container PID 1), `_proxy`
  (allowlist proxy), `_session` (no-new-privileges shim), `_sessions` (session count for Apple container) and
  `_ready` (readiness probe, run as nobody by absolute path) are hidden subcommands, not user API.

## Commands

- `make build` builds `dist/agent-sandbox` with `CGO_ENABLED=0`.
  - On Linux the binary is copied into the container, so do not add cgo code.
  - On macOS it first builds `internal/selfbin/embedded/agent-sandbox-linux-arm64` (`GOOS=linux GOARCH=arm64`) and
    then the darwin binary with `-tags asb_embed`; the guest binary is embedded, so there is one file to install. The
    embedded file is gitignored. A plain `go build` has no guest binary and refuses to start a sandbox ("build with
    'make build'"); `go test ./...` still works. `darwin/amd64` is refused: Apple container needs Apple silicon.
- `make test` runs unit tests on the host OS. Focused: `go test ./internal/mounts -run TestName`.
- `make integration` needs the real runtime: rootless podman (>= 5) on Linux, or Apple `container` 1.8+ with its
  service running (`container system start`) on macOS. The first run builds the base image (network, minutes). It uses
  `-tags integration`; `make test` does not run it. The podman test files are `integration && linux`; the Apple tests
  are `integration && darwin` in `test/apple_test.go`. Focused:
  `go test -tags integration ./test -run TestName`.
- `make lint` is the gate: gofmt (must print nothing), `go vet` with and without the integration tag, `GOOS=linux` and
  `GOOS=darwin` vet, golangci-lint v2. CI is Linux-only: Prow runs `pull-agent-sandbox-test` (`make test`) and
  `pull-agent-sandbox-govulncheck` as root in a `golang` container, and the GitHub `lint` workflow runs golangci-lint
  and `GOOS=darwin` vet on ubuntu. No CI job runs integration tests, and the Apple/macOS paths and darwin-only code
  are at most vetted, never tested; run `make lint test` locally, plus integration tests (on each affected host OS)
  when touching runtime or isolation. The mount-namespace ancestor-lock test skips where unprivileged; set
  `ASB_REQUIRE_MOUNTNS=1` (any non-empty value) to make it fail instead, as privileged CI should.

## Golden files

- **Linux goldens are frozen by default.** `internal/sandbox/testdata/*.golden` and
  `internal/initd/testdata/*.golden` must stay byte-identical unless a Linux behaviour intentionally changes. Do not
  run `-update` casually; new host behaviour gets new golden files (for example
  `internal/applecontainer/testdata/*.golden` or an Apple-only ruleset such as `restricted-vmnet.golden`). The one intentional change already made
  is the `agent-sandbox.config` policy-hash label in `internal/sandbox/testdata/run-{ro,worktree}.golden`, because
  the policy hash normalizes the staged binary path (spec 2.4, 12.3); the podman mount plan itself is unchanged.
  Linux plans have no `--lock-ancestor`/`--ro-runtime` flags (Linux containers drop `CAP_SYS_ADMIN` and Linux lowers
  no Apple runtime read-only paths), and the Linux `run-{ro,worktree}.golden` files were last changed only by that
  policy-hash label. The Apple `internal/applecontainer/testdata/` goldens are `run-ro`, `run-worktree`, `init-binds`
  and `exec-tty`: `run-ro` includes `--env-file`, native `--masked-path` for host-volume markers,
  `--lock-ancestor=/Users/u/src` and
  `--ro-runtime` flags for `.git`, `.agent-sandbox` and `/opt/agent-sandbox/bin`; `run-worktree` includes native
  `--read-only-path` for the worktree `.git` file and admin files, `--masked-path` for host-volume markers,
  `--lock-ancestor` flags, `--read-only-path`/`--ro-runtime` flags for worktree admin files and runtime read-only path
  targets, and a hash change for host-volume-covered overlays; `init-binds` covers `--lock-ancestor`,
  `--ro-bind-from`, `--bind-from`, `--detach` and `--ro-runtime`; `exec-tty` covers `container exec` through
  `_session` and the session env argument order.
- The Linux files are rewritten with `go test ./internal/sandbox ./internal/initd -update` (flag after the package
  list) only when a Linux behaviour intentionally changes. Review the diff: these are the podman mount plan and
  nftables rulesets, both security-critical. The Apple goldens are updated with
  `go test ./internal/applecontainer -update`.

## Rules that are easy to break

- `internal/mounts` and `internal/initd/netrules.go` must stay pure: no engine, syscalls or host probing, so their
  plans remain golden-testable. Treat changes there as security changes and update the integration escape tests.
  Host platform probes and shared host fd-relative no-follow helpers live in `internal/hostfs`; `internal/volstore`
  uses those shared descriptor primitives (keeping only mutation-specific wrappers such as `RemoveTree`/chmod repair)
  and opens parent components no-follow from `/`. Ancestor locks for
  read-only overlays on Apple container are security-critical: keep `mounts.OverlayAncestors` and
  `_init --lock-ancestor` guest self-binds for host-bind providers and host-directory-backed volumes (Apple
  containers have CAP_SYS_ADMIN). Linux containers drop CAP_SYS_ADMIN and the podman plan has no ancestor-lock
  mounts; runtime named-volume overlays (home/cache) live only inside the session-owned volume, not host files.
- `secrets.env` uses native `--env-file` on the container start: `podman run --env-file` on Linux and
  `container run --env-file` on macOS. Do not remove `EnvFile` or add custom parsing of that file or forwarding of
  it on exec; its values stay out of argv (only the `--env-file <path>` argument appears).
- Credential profiles (`internal/credstore`, spec 3.6) live in the host keychain via `github.com/zalando/go-keyring`
  (pure Go: macOS `/usr/bin/security`, Linux Secret Service). Keychain access goes only through the
  `credstore.Backend` interface with per-call timeouts and read-back verification after `Set`; never call
  go-keyring's package-level `MockInit` (tests use `credstoretest.Mem`). Profile values reach a session only through
  `engine.Stdio.Env` (the `podman exec` / `container exec` process environment, merged by `engine.MergeEnv`, which
  must drop inherited variables of the same names) with key-only `--env KEY` in the exec argv; never put values in
  argv, a file, the run argv or the container config, and never add profiles to the policy hash (they are per
  session). Errors and listings never contain values.
- Session argv carries only session env through `sandbox.SessionEnvArgs` (`internal/sandbox/args.go`): pass-through
  names `TERM`, `COLORTERM`, `LANG`, `ZELLIJ`; anti-telemetry defaults `DISABLE_TELEMETRY=1`,
  `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`; then `SessionEnv(cfg.Env, profileKeys, wrapperEnv)` (config env
  sorted by key, then the profile's key names, key-only, then cache vars, worktree `GIT_CONFIG_*` entries and the
  allowlist proxy). On macOS `buildExecArgv` also appends `HOME=<raw $HOME>` and the `GIT_CONFIG`
  `safe.directory=*` entries. `internal/config` validation (`config.CheckEnvKey`, shared by config
  `env` and profile keys) refuses only `HOME`, `PATH`, `USER`, proxy variables, `GIT_CONFIG*` keys and the cache
  preset variables; the secrets file is only
  checked with `Lstat` for a regular non-symlink file + mode 0600 and is not parsed by agent-sandbox. Keep config
  validation and session argv construction consistent with that list, and do not document pass-through/anti-telemetry
  keys as reserved.
- Mount sources that contain protected paths (including `/System`, `/System/Volumes`, bare `/System/Volumes/Data`
  and `/.vol` aliases on macOS) are refused; guest mount destinations are not host-canonicalized, and `$HOME` keeps
  its raw host spelling as the guest home mount destination/session HOME while the project stays at its real host
  path (a project under the resolved real home is therefore not lexically under the raw guest `$HOME`; host checks
  canonicalize the resolved path). Network operations validate the full `labels.Network` label
  set (managed plus project root, project ID and sandbox name) and never delete unlabelled, foreign or
  incomplete-ownership networks; `NetworkRemove` takes the expected labels and refuses incomplete expectations.
- Never invoke host `git` for project discovery or inspection; root discovery is pure Go. Every host `git` call must
  go through `internal/hostgit.Runner`, which disables system config, hooks and fsmonitor and strips inherited
  `GIT_*` variables.
- Fail closed. `_init` must exit non-zero before writing `/run/asb/ready` if the network rules, read-only/write file
  binds, hostname/seccomp confinement or proxy cannot be set up; never add an unfiltered fallback. Runtime access goes
  through the thin CLI wrappers in `internal/podman` and `internal/applecontainer` (JSON output), not Go bindings.
  `run` deliberately has no `--rm`.
- The project is mounted at its real host absolute path and the cwd is mapped into it. Do not switch to
  `/workspace`-style paths: error messages and `file:line` links depend on the host paths.
- Adding a config key touches several places: `internal/config/config.go`, `validate.go`, `README.md`, the design
  spec, and `configTemplate` in `internal/app/manage.go`. `allow_case_insensitive_fs` is global only (a project
  config setting it is an error), so the scaffold only mentions it in a comment.
- Do not reintroduce a mutable global `hostOS`/platform variable. Platform selection lives in per-OS files and build
  tags (`internal/config/host_*.go`, `internal/project/project.go` taking `goos` where testable, `internal/app/host_*.go`,
  `internal/selfbin/*_darwin.go`/`host_*.go`); keep pure helpers injectable so darwin behaviour stays unit-testable on
  Linux.
- Labels are defined only in `internal/labels` and listed only in the spec 2.1 table; use the constants and builders,
  never a literal key. Never rename a key or value: objects from older versions would be orphaned.
  `labels_test.go` is the one place that spells them out. Apple `container` objects use the same labels;
  `ListContainers` passes repeated native `--label key=value` flags (1.8.0 minimum); volume/network/image lists have
  no label filter and stay client-side.
- Integration tests isolate state with `AGENT_SANDBOX_CONFIG_DIR` and `AGENT_SANDBOX_DATA_DIR`; never change
  `XDG_CONFIG_HOME`/`XDG_DATA_HOME` (podman keeps its image store there). Tests clean up by
  `agent-sandbox.project-id` labels. On macOS, projects must live under `$HOME`, not `$TMPDIR`: `$TMPDIR` is also the
  runtime dir and `CheckRoot` refuses a project that overlaps it.
- Apple container specifics: Apple applies no seccomp filter and has no user namespace or `--security-opt
  no-new-privileges`, so `_init` (vmnet profile) and `_session` install podman's default profile (`internal/seccomp`,
  embedded unmodified; `seccomp.SandboxCaps` must equal podman's `--cap-add`) and sessions run through `_session`;
  every sandbox has its own network, never `default`, created before the run and removed by stop and prune;
  single-file mounts are impossible, so in-place read-only files use the native `--read-only-path` (verified by
  `_init --ro-runtime` fail-closed because the runtime skips missing paths silently), read-only files not shown by a
  host bind are staged and bound by `_init --ro-bind-from`, a read-write file
  is bound from its shared parent directory, which `_init` detaches (fail closed) before the ready file, and the
  internal `.agent-sandbox-volume` marker in host-backed volumes is hidden with native `--masked-path` (Stage
  refuses a symlink or non-regular marker because `--masked-path` follows symlinks); that directory
  must pass `config.CheckShare` (a valid read-write directory mount containing nothing protected), and lowering
  verifies `Resolve(src) == src` without re-resolving, re-runs `CheckShare`, and hashes staged read-only sources;
  read-only overlay ancestors on Apple container are locked as mountpoints via `_init --lock-ancestor` recursive
  self-binds for host-bind providers and host-directory-backed volumes (native `--read-only-path` does not lock
  ancestors; Linux containers drop CAP_SYS_ADMIN and
  Linux plans have no ancestor-lock mounts), and lowering passes every runtime read-only path target (read-only
  directory mounts and `--read-only-path` files) as
  `_init --ro-runtime` so `_init` verifies each is present and `ro` in `/proc/self/mountinfo` after the locks and
  guest binds (fail closed before ready); the concurrent same-project session rename window between Apple applying a
  runtime read-only path and `_init` installing the lock remains a documented residual risk, not fully closed; every
  host directory bind destination nested under another host-directory bind (home/cache volumes and any writable
  external mount) is
  validated no-follow before `container run`, file mounts stay staged/created no-follow by `_init`, Apple mount
  sources are revalidated immediately before `container run` and the documented path-based bind TOCTOU window must
  not be described as fully closed; snapshots/walks of protected files are component-wise fd-relative no-follow;
  `_session` checks `CapInh` too; never stage a read-write file as a copy or hard link (Apple resolves hard links by
  the host's last-used name); `_init` has `CAP_DAC_OVERRIDE` while creating mount targets and loses it at the drop;
  on macOS never prune a staged binary directory still referenced by any existing container's binary label.
  Missing-object cleanup treats both 1.7's `Error: <kind> ... not found` and 1.8.0's
  `Error: notFound: "container with ID ... not found"` diagnostics as missing; volume/network delete's 1.8.0
  `failed to delete one or more ...` text is confirmed by re-inspecting existence before it is ignored, and
  `ImageRemove` uses `image delete --force` (ignores only not-found) while keeping its manual in-use guard because
  the CLI deletes in-use images.
  Worktrees follow spec 5.3, including placing worktrees in `.agent-sandbox-worktrees` at the volume root when the
  data dir is case-insensitive and the project is not (the folder is protected from project roots and mounts), and
  keeping the worktree admin files regular non-symlinks. Do not weaken these.
