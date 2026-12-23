package hostgit

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestCommandEnv(t *testing.T) {
	got := CommandEnv([]string{"HOME=/h", "GIT_DIR=/evil", "GIT_CONFIG_GLOBAL=/x", "PATH=/bin"})
	want := []string{"HOME=/h", "PATH=/bin", "GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0"}
	if !slices.Equal(got, want) {
		t.Errorf("CommandEnv = %q", got)
	}
}

func TestArgs(t *testing.T) {
	got := Args("/r", "status")
	want := []string{"-C", "/r", "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "status"}
	if !slices.Equal(got, want) {
		t.Errorf("Args = %q", got)
	}
}

// TestRunnerIgnoresRepoHooksAndFsmonitor uses real git: a hostile repo
// config must not execute anything.
func TestRunnerIgnoresRepoHooksAndFsmonitor(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "pwned")
	r := Runner{}
	ctx := context.Background()
	if _, err := r.Run(ctx, dir, "init", "-q"); err != nil {
		t.Skipf("git unavailable: %v", err)
	}
	hook := filepath.Join(dir, ".git", "hooks", "post-checkout")
	if err := os.WriteFile(hook, []byte("#!/bin/sh\ntouch "+marker+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(dir, ".git", "config")
	f, err := os.OpenFile(cfg, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("[core]\n\tfsmonitor = touch " + marker + "\n"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"status"},
		{"-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "--allow-empty", "-m", "x"},
		{"checkout", "-q", "-b", "other"},
	} {
		if _, err := r.Run(ctx, dir, args...); err != nil {
			t.Fatalf("git %v: %v", args, err)
		}
	}
	if _, err := os.Stat(marker); err == nil {
		t.Error("a repo hook or fsmonitor ran on the host")
	}

	_, err = r.Run(ctx, dir, "rev-parse", "--verify", "refs/heads/nope")
	var ee *ExitError
	if !errors.As(err, &ee) || ee.Code == 0 || !strings.Contains(ee.Error(), "rev-parse") {
		t.Errorf("want ExitError, got %v", err)
	}
}

func TestFilterOverrides(t *testing.T) {
	got, err := filterOverrides([]byte("filter.lfs.clean\x00filter.lfs.process\x00filter.a.b.smudge\x00filter.clean\x00"))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"-c", "filter.lfs.clean=", "-c", "filter.lfs.smudge=", "-c", "filter.lfs.process=", "-c", "filter.lfs.required=false",
		"-c", "filter.a.b.clean=", "-c", "filter.a.b.smudge=", "-c", "filter.a.b.process=", "-c", "filter.a.b.required=false",
	}
	if !slices.Equal(got, want) {
		t.Errorf("filterOverrides = %q", got)
	}
	// -c splits at the first '=': such a driver cannot be overridden.
	if _, err := filterOverrides([]byte("filter.a=b.clean\x00")); err == nil {
		t.Error("a driver name containing '=' is not refused")
	}
}

// TestRunWithoutFiltersRunsNoDriver uses real git: a configured clean
// filter must not run during status, and a required one must not fail it.
func TestRunWithoutFiltersRunsNoDriver(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "pwned")
	r := Runner{}
	ctx := context.Background()
	if _, err := r.RunWithoutFilters(ctx, dir, "init", "-q"); err != nil {
		t.Skipf("git unavailable: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "f.txt"), []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".gitattributes"), []byte("*.txt filter=Evil\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"config", "filter.Evil.clean", "touch " + marker + "; cat"},
		{"config", "filter.Evil.required", "true"},
		{"add", "f.txt"},
	} {
		if _, err := r.RunWithoutFilters(ctx, dir, args...); err != nil {
			t.Fatalf("git %v: %v", args, err)
		}
	}
	if _, err := os.Stat(marker); err == nil {
		t.Error("RunWithoutFilters ran a filter driver")
	}
}

// TestStreamWithoutFilters: the output goes to the writer as git produces
// it, not into a buffer, and filter drivers are disabled as in
// RunWithoutFilters.
func TestStreamWithoutFilters(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "pwned")
	r := Runner{}
	ctx := context.Background()
	if _, err := r.Run(ctx, dir, "init", "-q"); err != nil {
		t.Skipf("git unavailable: %v", err)
	}
	for name, content := range map[string]string{"f.txt": "x\n", ".gitattributes": "*.txt filter=evil\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := r.Run(ctx, dir, "config", "filter.evil.clean", "touch "+marker+"; cat"); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	if err := r.StreamWithoutFilters(ctx, dir, &out, "status", "--porcelain=v1"); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); !strings.Contains(got, "?? f.txt\n") {
		t.Errorf("streamed output = %q", got)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Error("StreamWithoutFilters ran a filter driver")
	}
	err := r.StreamWithoutFilters(ctx, dir, &out, "rev-parse", "--verify", "refs/heads/nope")
	var ee *ExitError
	if !errors.As(err, &ee) || ee.Code == 0 {
		t.Errorf("want ExitError, got %v", err)
	}
}
