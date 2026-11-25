//go:build integration

package test

import (
	"encoding/json"
	"fmt"
	"maps"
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
	var realBefore map[string]string
	var preflightErr error
	if runtime.GOOS == "darwin" {
		realBefore, preflightErr = realKeychainState()
	}
	code := m.Run()
	if preflightErr != nil {
		fmt.Fprintln(os.Stderr, "reading the real agent-sandbox Keychain before the tests:", preflightErr)
		code = 1
	}
	if runtime.GOOS == "darwin" {
		after, err := realKeychainState()
		switch {
		case err != nil:
			fmt.Fprintln(os.Stderr, "reading the real agent-sandbox Keychain after the tests:", err)
			code = 1
		case !maps.Equal(realBefore, after):
			fmt.Fprintln(os.Stderr, "the real agent-sandbox Keychain changed during the tests")
			code = 1
		}
		if leftovers, err := keychainLeftovers(); err != nil {
			fmt.Fprintln(os.Stderr, "reading integration Keychain leftovers:", err)
			code = 1
		} else if len(leftovers) > 0 {
			fmt.Fprintln(os.Stderr, "integration test Keychain leftovers (cleanup did not run):")
			for _, l := range leftovers {
				fmt.Fprintln(os.Stderr, "  "+l)
			}
			code = 1
		}
	}
	if leftovers, err := testLeftovers(); err != nil {
		fmt.Fprintln(os.Stderr, "checking integration leftovers:", err)
		code = 1
	} else if len(leftovers) > 0 {
		fmt.Fprintln(os.Stderr, "integration test leftovers (cleanup did not run):")
		for _, l := range leftovers {
			fmt.Fprintln(os.Stderr, "  "+l)
		}
		code = 1
	}
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

type keychainItem struct {
	Service, Account, Modified string
}

// keychainItems reads item metadata only (dump-keychain without -d).
func keychainItems() ([]keychainItem, error) {
	if runtime.GOOS != "darwin" {
		return nil, nil
	}
	out, err := exec.Command("/usr/bin/security", "dump-keychain").Output()
	if err != nil {
		return nil, err
	}
	var items []keychainItem
	var cur keychainItem
	inItem := false
	flush := func() {
		if inItem && cur.Service != "" && cur.Account != "" {
			items = append(items, cur)
		}
	}
	for _, line := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(line, "keychain:") {
			flush()
			inItem = true
			cur = keychainItem{}
			continue
		}
		if !inItem {
			continue
		}
		switch {
		case strings.HasPrefix(line, `    "acct"<blob>=`):
			cur.Account = keychainBlob(line)
		case strings.HasPrefix(line, `    "svce"<blob>=`):
			cur.Service = keychainBlob(line)
		case strings.HasPrefix(line, `    "mdat"<timedate>=`):
			if i := strings.Index(line, `"`); i >= 0 {
				if j := strings.LastIndex(line, `"`); j > i {
					cur.Modified = line[i+1 : j]
				}
			}
		}
	}
	flush()
	return items, nil
}

func keychainBlob(line string) string {
	i := strings.LastIndex(line, `="`)
	if i < 0 {
		return ""
	}
	rest := line[i+2:]
	if !strings.HasSuffix(rest, `"`) {
		return ""
	}
	return strings.TrimSuffix(rest, `"`)
}

// realKeychainState is the account -> modification date map of the real
// service. The tests must not change it.
func realKeychainState() (map[string]string, error) {
	items, err := keychainItems()
	if err != nil {
		return nil, err
	}
	m := map[string]string{}
	for _, it := range items {
		if it.Service == "agent-sandbox" {
			m[it.Account] = it.Modified
		}
	}
	return m, nil
}

// keychainLeftovers reports items in isolated services (suffixed default or
// explicit test service). The real service is handled by realKeychainState.
func keychainLeftovers() ([]string, error) {
	items, err := keychainItems()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, it := range items {
		if it.Service == "agent-sandbox" {
			continue
		}
		if strings.HasPrefix(it.Service, "agent-sandbox.") || strings.HasPrefix(it.Service, "agent-sandbox-test-") {
			out = append(out, "keychain "+it.Service+" / "+it.Account)
		}
	}
	return out, nil
}

// testLeftovers reports containers, volumes and images whose project id is
// one of the integration tests' asb-it-* ids. It runs after m.Run, when all
// test cleanups have finished. Any command or JSON error is returned, not
// ignored, so a broken guard fails the suite.
func testLeftovers() ([]string, error) {
	if runtime.GOOS != "darwin" {
		return nil, nil
	}
	var leftovers []string
	var cs []struct {
		ID            string `json:"id"`
		Configuration struct {
			Labels map[string]string `json:"labels"`
		} `json:"configuration"`
	}
	out, err := exec.Command("container", "list", "--all", "--format", "json").Output()
	if err != nil {
		return nil, fmt.Errorf("container list: %w", err)
	}
	if err := json.Unmarshal(out, &cs); err != nil {
		return nil, fmt.Errorf("container list json: %w", err)
	}
	for _, c := range cs {
		if strings.HasPrefix(c.Configuration.Labels[labels.ProjectID], "asb-it-") {
			leftovers = append(leftovers, "container "+c.ID)
		}
	}
	var vs []struct {
		Configuration struct {
			Name   string            `json:"name"`
			Labels map[string]string `json:"labels"`
		} `json:"configuration"`
	}
	out, err = exec.Command("container", "volume", "list", "--format", "json").Output()
	if err != nil {
		return nil, fmt.Errorf("container volume list: %w", err)
	}
	if err := json.Unmarshal(out, &vs); err != nil {
		return nil, fmt.Errorf("container volume list json: %w", err)
	}
	for _, v := range vs {
		if strings.HasPrefix(v.Configuration.Labels[labels.ProjectID], "asb-it-") {
			leftovers = append(leftovers, "volume "+v.Configuration.Name)
		}
	}
	var is []struct {
		Configuration struct {
			Name string `json:"name"`
		} `json:"configuration"`
	}
	out, err = exec.Command("container", "image", "list", "--format", "json").Output()
	if err != nil {
		return nil, fmt.Errorf("container image list: %w", err)
	}
	if err := json.Unmarshal(out, &is); err != nil {
		return nil, fmt.Errorf("container image list json: %w", err)
	}
	for _, im := range is {
		if strings.HasPrefix(im.Configuration.Name, "localhost/asb-asb-it-") {
			leftovers = append(leftovers, "image "+im.Configuration.Name)
		}
	}
	return leftovers, nil
}
