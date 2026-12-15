# do not rely on /bin/sh, it can be a symlink to anything (sh/bash/dash/busybox/etc).
SHELL := bash
.ONESHELL:
.SHELLFLAGS := -eu -o pipefail -c

# The binary is copied into the container, so it must be static.
export CGO_ENABLED := 0

# On macOS the darwin binary embeds the linux/arm64 guest binary, so one
# file is installed. Apple container requires Apple silicon. The recipes are
# single shell commands so they also work with macOS's make 3.81, which
# ignores .ONESHELL.
.PHONY: guest
guest: ## macOS: build the linux/arm64 guest binary that build and install embed.
	case "$$(go env GOOS)/$$(go env GOARCH)" in \
	  darwin/arm64) GOOS=linux GOARCH=arm64 go build -o internal/selfbin/embedded/agent-sandbox-linux-arm64 ./cmd/agent-sandbox ;; \
	  darwin/*) echo "agent-sandbox: darwin/$$(go env GOARCH) is unsupported: Apple container needs Apple silicon (darwin/arm64)" >&2; exit 1 ;; \
	esac

.PHONY: install
install: guest ## Install the binary to $GOBIN.
	if [ "$$(go env GOOS)" = darwin ]; then go install -tags asb_embed ./cmd/agent-sandbox; \
	else go install ./cmd/agent-sandbox; fi

.PHONY: build
build: guest ## Build dist/agent-sandbox.
	if [ "$$(go env GOOS)" = darwin ]; then go build -tags asb_embed -o dist/agent-sandbox ./cmd/agent-sandbox; \
	else go build -o dist/agent-sandbox ./cmd/agent-sandbox; fi

.PHONY: test
test: ## Run unit tests.
	go test ./...

# Needs the real runtime (rootless podman on Linux, Apple container on macOS); the first run builds the base image.
integration: ## Run integration tests (rootless podman on Linux, Apple container on macOS).
	go test -tags integration -count=1 -timeout 30m ./test/...

lint:
	gofmt -l . | (! grep .)
	go vet ./...
	GOOS=linux go vet ./...
	GOOS=darwin go vet ./...
	go vet -tags integration ./...
	GOOS=linux go vet -tags integration ./...
	GOOS=darwin go vet -tags integration ./...
	golangci-lint run --verbose ./...

govulncheck: ## Check dependencies for known vulnerabilities.
	go run golang.org/x/vuln/cmd/govulncheck@latest ./...
