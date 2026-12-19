package sandbox

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

var goDL = GoDownload{
	Image: "localhost/asb-p-1:abc", Tree: "/home/me/proj", Volume: "asb-p-1-go-mod",
	UID: 1000, GID: 1000, Network: "asb-p-1-default",
}

// The download runs the trusted go command alone, with full network, so the
// Go settings that pick hosts are pinned: proxy.golang.org only, no direct
// VCS fetches, no environment file, nothing private or insecure.
func TestGoDownloadEnvPinsTheProxy(t *testing.T) {
	env := GoDownloadEnv()
	for _, want := range []string{
		"GOPROXY=https://proxy.golang.org", "GOSUMDB=sum.golang.org", "GOENV=off", "GOFLAGS=",
		"GOPRIVATE=", "GONOPROXY=", "GONOSUMDB=", "GOINSECURE=", "GOVCS=*:off",
		"GOTOOLCHAIN=auto", "GOMODCACHE=/cache/go-mod",
	} {
		if !slices.Contains(env, want) {
			t.Errorf("env lacks %q: %v", want, env)
		}
	}
	for _, e := range env {
		if strings.Contains(e, "direct") {
			t.Errorf("env allows direct fetches: %q", e)
		}
	}
}

func TestGoDownloadArgsPodman(t *testing.T) {
	got := strings.Join(GoDownloadArgs(goDL), " ")
	for _, want := range []string{
		"run --rm ", "--userns=keep-id --user 1000:1000", "--cap-drop=all", "no-new-privileges", "--network pasta",
		"-v asb-p-1-go-mod:/cache/go-mod ", "-v /home/me/proj:/home/me/proj:ro ", "-w /home/me/proj",
		"--env GOPROXY=https://proxy.golang.org", " localhost/asb-p-1:abc sh -c ", "-modfile=/tmp/asb.mod",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("args lack %q:\n%s", want, got)
		}
	}
	for _, bad := range []string{"home", "--env-file", "secrets"} {
		if strings.Contains(strings.ReplaceAll(got, "/home/me/proj", ""), bad) {
			t.Errorf("args contain %q:\n%s", bad, got)
		}
	}
}

// A workspace is downloaded from a writable copy with absolute use paths:
// go writes go.work.sum next to go.work, and the tree is read-only.
func TestGoDownloadWorkspaceUsesWritableCopy(t *testing.T) {
	tree := t.TempDir()
	if err := os.WriteFile(filepath.Join(tree, "go.work"), []byte("go 1.27\n\nuse ./m\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "go"), []byte("#!/bin/sh\ncat \"$GOWORK\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", "-c", GoDownloadCommand[2])
	cmd.Dir = tree
	cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("workspace prefetch: %v: %s", err, out)
	}
	if !strings.Contains(string(out), filepath.Join(tree, "m")) {
		t.Errorf("GOWORK copy = %q, want the absolute use path under %s", out, tree)
	}
}
