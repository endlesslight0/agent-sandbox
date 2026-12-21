# do not rely on /bin/sh, it can be a symlink to anything (sh/bash/dash/busybox/etc).
SHELL := bash
.ONESHELL:
.SHELLFLAGS := -eu -o pipefail -c

# The binary is copied into the container, so it must be static.
export CGO_ENABLED := 0

GO_OS   := $(shell go env GOOS)
GO_ARCH := $(shell go env GOARCH)

# On macOS the darwin binary embeds the linux/arm64 guest binary, so one
# file is installed. Apple container requires Apple silicon. Branch with make
# conditionals rather than shell: macOS's make 3.81 ignores .ONESHELL.
ifeq ($(GO_OS),darwin)
BUILD_TAGS := -tags asb_embed
endif

.PHONY: install
install: guest ## Install the binary to $GOBIN.
	go install $(BUILD_TAGS) ./cmd/agent-sandbox

.PHONY: guest
guest: ## macOS: build the linux/arm64 guest binary that build and install embed.
ifeq ($(GO_OS)/$(GO_ARCH),darwin/arm64)
	GOOS=linux GOARCH=arm64 go build -o internal/selfbin/embedded/agent-sandbox-linux-arm64 ./cmd/agent-sandbox
else ifeq ($(GO_OS),darwin)
	@echo "agent-sandbox: darwin/$(GO_ARCH) is unsupported: Apple container needs Apple silicon (darwin/arm64)" >&2; exit 1
endif

.PHONY: build
build: guest ## Build dist/agent-sandbox.
	go build $(BUILD_TAGS) -o dist/agent-sandbox ./cmd/agent-sandbox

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
