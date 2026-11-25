# AGENTS.md

`agent-sandbox` is a Go CLI that runs AI coding agents in a per-project sandbox. On Linux the engine is rootless
podman; on macOS (26+, Apple silicon) it is Apple `container`, one lightweight VM per sandbox. The adversary is the
agent: a change that weakens isolation is a bug even if the tests pass.

## Source of truth

- `docs/specs/2026-11-12-agent-sandbox-design.md` is the approved design. Package comments cite it as `(spec 4.4)`;
  keep comments and the spec in sync when behavior changes. Section 12 covers the Apple container engine; section 13
  covers `doctor` and `setup` on macOS.
- `README.md` is the user-facing contract: CLI, config keys, residual risks.
- `cmd/agent-sandbox/main.go` is the CLI; `internal/app` wires the commands. `_init` (container PID 1), `_proxy`
  (allowlist proxy), `_session` (no-new-privileges shim) and `_sessions` (session count for Apple container) are
  hidden subcommands, not user API.

## Commands

- `make build` builds `dist/agent-sandbox` with `CGO_ENABLED=0`.
  - On Linux the binary is copied into the container, so do not add cgo code.
  - On macOS it first builds `internal/selfbin/embedded/agent-sandbox-linux-arm64` (`GOOS=linux GOARCH=arm64`) and
    then the darwin binary with `-tags asb_embed`; the guest binary is embedded, so there is one file to install. The
    embedded file is gitignored. A plain `go build` has no guest binary and refuses to start a sandbox ("build with
    'make build'"); `go test ./...` still works. `darwin/amd64` is refused: Apple container needs Apple silicon.
- `make test` runs unit tests on the host OS. Focused: `go test ./internal/mounts -run TestName`.
- `make integration` needs the real runtime: rootless podman (>= 5) on Linux, or Apple `container` 1.7+ with its
  service running (`container system start`) on macOS. The first run builds the base image (network, minutes). It uses
  `-tags integration`; `make test` does not run it. The podman test files are `integration && linux`; the Apple tests
  are `integration && darwin` in `test/apple_test.go`. Focused:
  `go test -tags integration ./test -run TestName`.
- `make lint` is the gate: gofmt (must print nothing), `go vet` with and without the integration tag, `GOOS=linux` and
  `GOOS=darwin` vet, golangci-lint v2. There is no CI; run `make lint test`, plus integration tests when
  touching runtime or isolation.

## Golden files

- **Linux goldens are frozen.** `internal/sandbox/testdata/*.golden` and `internal/initd/testdata/*.golden` must stay
  byte-identical. Do not run `-update` on them; new host behaviour gets new golden files (for example
  `internal/applecontainer/testdata/*.golden` or `restricted-vmnet.golden`).
- The Linux files are rewritten with `go test ./internal/sandbox ./internal/initd -update` (flag after the package
  list) when a Linux behaviour intentionally changes. Review the diff: these are the podman mount plan and nftables
  rulesets, both security-critical. The Apple goldens are updated the same way in `internal/applecontainer`.

## Rules that are easy to break

- `internal/mounts` and `internal/initd/netrules.go` must stay pure: no engine, syscalls or host probing, so their
  plans remain golden-testable. Treat changes there as security changes and update the integration escape tests.
- Never invoke host `git` for project discovery or inspection; root discovery is pure Go. Every host `git` call must
  go through `internal/hostgit.Runner`, which disables system config, hooks and fsmonitor.
- Fail closed. `_init` must exit non-zero before writing `/run/asb/ready` if the network rules, read-only binds or
  proxy cannot be set up; never add an unfiltered fallback. Runtime access goes through the thin CLI wrappers in
  `internal/podman` and `internal/applecontainer` (JSON output), not Go bindings. `run` deliberately has no `--rm`.
- The project is mounted at its real host absolute path and the cwd is mapped into it. Do not switch to
  `/workspace`-style paths: error messages and `file:line` links depend on the host paths.
- Adding a config key touches several places: `internal/config/config.go`, `validate.go`, `README.md`, the design
  spec, and `configTemplate` in `internal/app/manage.go`. `allow_case_insensitive_fs` is the exception: it is global
  only, so the scaffold only mentions it in a comment (a project config setting it is an error).
- On macOS secrets go to `container exec --env NAME` only, never `container run`: PID 1 and the allowlist proxy must
  not receive them. Values live only in the exec process environment; argv carries the names. Linux keeps
  `podman run --env-file`.
- `internal/secrets` is the only writer of `secrets.env` and the only code that touches `KeychainStore`; nothing
  else may write or echo a value. Setup reads secrets only with echo off, never in argv, never logs them, and prints
  key names only. Keychain Set sends the value twice on stdin and verifies by sha256; a value never enters argv.
  `keychain_prompt = true` only adds `-T ""` to the add command; never put a value in an argument. Setup
  reads another tool's credential store only for the version-aware OpenCode import (read-only, metadata first, the
  key only after an explicit yes); never widen that.
- Labels are defined only in `internal/labels` and listed only in the spec 2.1 table; use the constants and builders,
  never a literal key. Never rename a key or value: objects from older versions would be orphaned.
  `labels_test.go` is the one place that spells them out. Apple `container` objects use the same labels; its CLI has no
  `--filter`, so listings are filtered client-side.
- Integration tests isolate state with `AGENT_SANDBOX_CONFIG_DIR` and `AGENT_SANDBOX_DATA_DIR`; never change
  `XDG_CONFIG_HOME`/`XDG_DATA_HOME` (podman keeps its image store there). Tests clean up by
  `agent-sandbox.project-id` labels. On macOS, projects must live under `$HOME`, not `$TMPDIR`: `$TMPDIR` is also the
  runtime dir and `CheckRoot` refuses a project that overlaps it.
- Apple container specifics: Apple applies no seccomp filter and has no user namespace or `--security-opt
  no-new-privileges`, so `_init` (vmnet profile) and `_session` install podman's default profile (`internal/seccomp`,
  embedded unmodified; `seccomp.SandboxCaps` must equal podman's `--cap-add`) and sessions run through `_session`;
  every sandbox has its own network, never `default`, created before the run and removed by stop and prune;
  single-file mounts are impossible, so read-only files are guest binds and a read-write file
  is bound from its shared parent directory, which `_init` detaches (fail closed) before the ready file; never stage a
  read-write file as a copy or hard link (Apple resolves hard links by the host's last-used name); `_init` has
  `CAP_DAC_OVERRIDE` while creating mount targets and loses it at the drop. Do not weaken these.
