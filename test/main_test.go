//go:build integration

package test

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"k8c.io/agent-sandbox/internal/labels"
)

var bin, nftflushBin string

type result struct {
	stdout, stderr string
	code           int
}

// TestMain builds the binaries the tests drive. On macOS the darwin binary
// embeds a linux/arm64 guest binary, and nftflush is also built for the
// guest, where the integration tests run it.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "asb-it-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	bin = filepath.Join(dir, "agent-sandbox")
	nftflushBin = filepath.Join(dir, "nftflush")
	build := func(out, pkg string, env ...string) {
		cmd := exec.Command("go", "build", "-o", out, pkg)
		cmd.Dir = ".."
		cmd.Env = append(append(os.Environ(), "CGO_ENABLED=0"), env...)
		cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
		if err := cmd.Run(); err != nil {
			fmt.Fprintln(os.Stderr, "building", pkg+":", err)
			_ = os.RemoveAll(dir)
			os.Exit(1)
		}
	}
	if runtime.GOOS == "darwin" {
		// cmd.Dir is ".." below, so make the output absolute: a relative
		// path would land outside the repo and leave the darwin build
		// embedding a stale guest binary from an earlier `make build`.
		repo, err := filepath.Abs("..")
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			_ = os.RemoveAll(dir)
			os.Exit(1)
		}
		guest := filepath.Join(repo, "internal", "selfbin", "embedded", "agent-sandbox-linux-arm64")
		if err := os.Remove(guest); err != nil && !os.IsNotExist(err) {
			fmt.Fprintln(os.Stderr, "removing stale guest binary:", err)
			_ = os.RemoveAll(dir)
			os.Exit(1)
		}
		start := time.Now()
		build(guest, "./cmd/agent-sandbox", "GOOS=linux", "GOARCH=arm64")
		fi, err := os.Stat(guest)
		if err != nil {
			fmt.Fprintln(os.Stderr, "guest binary was not built at", guest+":", err)
			_ = os.RemoveAll(dir)
			os.Exit(1)
		}
		if fi.ModTime().Add(2 * time.Second).Before(start) {
			fmt.Fprintln(os.Stderr, "guest binary is older than this build:", fi.ModTime())
			_ = os.RemoveAll(dir)
			os.Exit(1)
		}
		build(nftflushBin, "./test/tools/nftflush", "GOOS=linux", "GOARCH=arm64")
		cmd := exec.Command("go", "build", "-tags", "asb_embed", "-o", bin, "./cmd/agent-sandbox")
		cmd.Dir = ".."
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
		if err := cmd.Run(); err != nil {
			fmt.Fprintln(os.Stderr, "building darwin agent-sandbox:", err)
			_ = os.RemoveAll(dir)
			os.Exit(1)
		}
	} else {
		build(bin, "./cmd/agent-sandbox")
		build(nftflushBin, "./test/tools/nftflush")
	}
	code := m.Run()
	if leftovers := testLeftovers(); len(leftovers) > 0 {
		fmt.Fprintln(os.Stderr, "integration test leftovers (cleanup did not run):")
		for _, l := range leftovers {
			fmt.Fprintln(os.Stderr, "  "+l)
		}
		code = 1
	}
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

// testLeftovers reports containers, volumes and images whose project id is
// one of the integration tests' asb-it-* ids. It runs after m.Run, when all
// test cleanups have finished.
func testLeftovers() []string {
	if runtime.GOOS != "darwin" {
		return nil
	}
	var leftovers []string
	var cs []struct {
		ID            string `json:"id"`
		Configuration struct {
			Labels map[string]string `json:"labels"`
		} `json:"configuration"`
	}
	if out, err := exec.Command("container", "list", "--all", "--format", "json").Output(); err == nil {
		_ = json.Unmarshal(out, &cs)
		for _, c := range cs {
			if strings.HasPrefix(c.Configuration.Labels[labels.ProjectID], "asb-it-") {
				leftovers = append(leftovers, "container "+c.ID)
			}
		}
	}
	var vs []struct {
		Configuration struct {
			Name   string            `json:"name"`
			Labels map[string]string `json:"labels"`
		} `json:"configuration"`
	}
	if out, err := exec.Command("container", "volume", "list", "--format", "json").Output(); err == nil {
		_ = json.Unmarshal(out, &vs)
		for _, v := range vs {
			if strings.HasPrefix(v.Configuration.Labels[labels.ProjectID], "asb-it-") {
				leftovers = append(leftovers, "volume "+v.Configuration.Name)
			}
		}
	}
	var is []struct {
		Configuration struct {
			Name string `json:"name"`
		} `json:"configuration"`
	}
	if out, err := exec.Command("container", "image", "list", "--format", "json").Output(); err == nil {
		_ = json.Unmarshal(out, &is)
		for _, im := range is {
			if strings.HasPrefix(im.Configuration.Name, "localhost/asb-asb-it-") {
				leftovers = append(leftovers, "image "+im.Configuration.Name)
			}
		}
	}
	return leftovers
}
