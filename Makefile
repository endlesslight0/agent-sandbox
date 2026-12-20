# do not rely on /bin/sh, it can be a symlink to anything (sh/bash/dash/busybox/etc).
SHELL := bash
.ONESHELL:
.SHELLFLAGS := -eu -o pipefail -c

# The binary is copied into the container, so it must be static.
export CGO_ENABLED := 0

.PHONY: install
install: ## Install the binary to $GOBIN.
	go install ./cmd/agent-sandbox

.PHONY: build
build: ## Build dist/agent-sandbox.
	go build -o dist/agent-sandbox ./cmd/agent-sandbox

.PHONY: test
test: ## Run unit tests.
	go test ./...

# Needs rootless podman; the first run builds the base image (network access).
integration: ## Run integration tests (rootless podman).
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
