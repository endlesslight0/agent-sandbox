# 2. Getting started

## Requirements

- Linux: rootless podman 5.0 or newer (developed on Fedora with podman 6, SELinux enforcing) and the `nf_tables`
  kernel module (`sudo modprobe nf_tables` if `_init` cannot apply its rules).
- macOS: 26 or newer on Apple silicon, Apple `container` 1.8.0 or newer (`brew install container`), with its service
  running (`container system start`; agent-sandbox never starts it).
- Go 1.27 to build from source.

## Install

```sh
CGO_ENABLED=0 go install k8c.io/agent-sandbox/cmd/agent-sandbox@main
```

`CGO_ENABLED=0` is required: the binary runs inside the sandbox as its init and must be static. agent-sandbox refuses
to start a sandbox from a cgo build.

On macOS use a checkout and `make install` (or `make build`, then copy `dist/agent-sandbox`), or install the
darwin/arm64 release archive. A plain `go install` has no embedded Linux guest binary and cannot start a sandbox. See
the [README](../../README.md#install) for release verification with cosign and the Gatekeeper quarantine note.

An `asb` symlink to the binary behaves identically.

## Authenticate the agent

Host logins are never mounted, and each project has its own home, so log in once through one of two mechanisms:

```sh
claude setup-token                 # on the host, once
agent-sandbox login claude         # paste the token; stored in the host keychain
```

or put tokens in `~/.config/agent-sandbox/secrets.env` (mode `0600`). Details in
[chapter 7](07-credentials.md).

## First run

```sh
cd ~/src/myproject
agent-sandbox init                     # optional: scaffold .agent-sandbox/ and trust it
agent-sandbox --profile claude -- claude
```

The first run builds the base image (Fedora by default); expect a few minutes. After that, starting is fast.

Without `-- CMD`, agent-sandbox runs `command` from the config, or `bash -l`. Piping works: a TTY is only allocated
when stdin is a terminal.

```sh
agent-sandbox                              # command from config, or bash -l
echo "fix the tests" | agent-sandbox -- claude -p
agent-sandbox -n feature -- claude         # second independent sandbox of the same project
```

The exit code of the command is passed through.

## Daily workflow

1. `cd` into the project and run the agent as above.
2. Review the agent's changes on the host with your normal tools. In `ro` git mode you stage and commit; in
   `worktree` mode review branch `asb/<name>`.
3. Read the warning printed after the session, if any (nested `.git`, new protected files). See
   [chapter 6](06-git-and-protected-files.md#post-session-scan).
4. Do nothing to stop: the sandbox exits after the idle timeout. `agent-sandbox stop` stops it now.

## Setting up a project

`agent-sandbox init` writes a commented `.agent-sandbox/config.toml` and a `Containerfile`, then records them as
trusted. Commit them so teammates get the same environment (they will be asked to approve them on first use).

```sh
agent-sandbox init --base debian:12 --caches go,npm
```

Edit the `Containerfile` to add project tools, with the base's package manager (`dnf`, `apt-get` or `apk`):

```Dockerfile
ARG BASE_IMAGE
FROM ${BASE_IMAGE}
RUN apt-get update && apt-get install -y --no-install-recommends golang && rm -rf /var/lib/apt/lists/*
```

The next run shows a diff and asks you to approve the change (`agent-sandbox trust` does the same explicitly).
