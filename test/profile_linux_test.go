//go:build integration && linux

package test

import (
	"bytes"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestProfileEnv(t *testing.T) {
	e := newProject(t, openNetwork)
	testProfileEnv(t, profileHarness{
		run: func(extra []string, stdin string, args ...string) result {
			return e.runEnv(extra, e.root, stdin, args...)
		},
		inspect: func() string {
			id, _ := e.container()
			out, err := exec.Command("podman", "inspect", id).Output()
			if err != nil {
				t.Fatal(err)
			}
			return string(out)
		},
		afterSession: func(marker string) { podmanStateLacks(t, e, marker) },
	})
}

// podmanStateLacks checks that podman's state database and the container's
// userdata do not keep the marker once the session that had it has ended:
// podman may record an exec session's environment only while it runs (spec
// 11).
func podmanStateLacks(t *testing.T, e *sandboxEnv, marker string) {
	t.Helper()
	out, err := exec.Command("podman", "info", "--format", "{{.Store.GraphRoot}}").Output()
	if err != nil {
		t.Fatal(err)
	}
	graph := strings.TrimSpace(string(out))
	id, _ := e.container()
	out, err = exec.Command("podman", "inspect", "--format", "{{.Id}}", id).Output()
	if err != nil {
		t.Fatal(err)
	}
	full := strings.TrimSpace(string(out))
	paths := []string{
		filepath.Join(graph, "db.sql"),
		filepath.Join(graph, "db.sql-wal"),
		filepath.Join(graph, "libpod", "bolt_state.db"),
	}
	_ = filepath.WalkDir(filepath.Join(graph, "overlay-containers", full, "userdata"), func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			paths = append(paths, p)
		}
		return nil
	})
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		if bytes.Contains(b, []byte(marker)) {
			t.Errorf("podman state %s still holds the profile value after the session", p)
		}
	}
}
