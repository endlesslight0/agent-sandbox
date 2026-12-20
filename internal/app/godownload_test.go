package app

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"k8c.io/agent-sandbox/internal/applecontainer"
	"k8c.io/agent-sandbox/internal/applecontainer/applecontainertest"
	"k8c.io/agent-sandbox/internal/config"
	"k8c.io/agent-sandbox/internal/mounts"
	"k8c.io/agent-sandbox/internal/paths"
	"k8c.io/agent-sandbox/internal/project"
)

func TestGoDownloadNeeded(t *testing.T) {
	tree := t.TempDir()
	stamp := filepath.Join(t.TempDir(), "state", "go-modules")
	allowlistGo := config.Config{Network: "allowlist", Caches: []string{"go"}}

	// No go.mod: nothing to download.
	if _, need, err := goDownloadNeeded(allowlistGo, tree, stamp, true); err != nil || need {
		t.Fatalf("no go.mod: need %v, %v", need, err)
	}
	if err := os.WriteFile(filepath.Join(tree, "go.mod"), []byte("module x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, cfg := range []config.Config{
		{Network: "restricted", Caches: []string{"go"}},
		{Network: "allowlist", Caches: []string{"npm"}},
	} {
		if _, need, err := goDownloadNeeded(cfg, tree, stamp, true); err != nil || need {
			t.Errorf("%+v: need %v, %v", cfg, need, err)
		}
	}
	hash, need, err := goDownloadNeeded(allowlistGo, tree, stamp, true)
	if err != nil || !need || hash == "" {
		t.Fatalf("first run: %q %v %v", hash, need, err)
	}
	if err := recordGoDownload(stamp, hash); err != nil {
		t.Fatal(err)
	}
	if _, need, _ := goDownloadNeeded(allowlistGo, tree, stamp, true); need {
		t.Error("needed again with an unchanged go.mod")
	}
	// A new go.sum means new modules.
	if err := os.WriteFile(filepath.Join(tree, "go.sum"), []byte("x v1 h1:abc\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	h2, need, _ := goDownloadNeeded(allowlistGo, tree, stamp, true)
	if !need || h2 == hash {
		t.Errorf("go.sum changed: need %v, hash %q", need, h2)
	}
	if err := recordGoDownload(stamp, h2); err != nil {
		t.Fatal(err)
	}
	// A new cache volume is empty, whatever the stamp says.
	if _, need, _ := goDownloadNeeded(allowlistGo, tree, stamp, false); !need {
		t.Error("not needed for a new volume")
	}
	if _, err := os.Stat(stamp); !os.IsNotExist(err) {
		t.Errorf("stamp kept for a new volume: %v", err)
	}
}

func TestGoDownloadNeededForGoWork(t *testing.T) {
	tree := t.TempDir()
	if err := os.WriteFile(filepath.Join(tree, "go.work"), []byte("go 1.22\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{Network: "allowlist", Caches: []string{"go"}}
	if _, need, err := goDownloadNeeded(cfg, tree, filepath.Join(t.TempDir(), "s"), true); err != nil || !need {
		t.Fatalf("go.work: need %v, %v", need, err)
	}
}

// The module files are the agent's: a FIFO must not hang the start and a
// symlink is never followed.
func TestGoDownloadNeededRefusesNonRegularModuleFiles(t *testing.T) {
	cfg := config.Defaults()
	cfg.Network = "allowlist"
	cfg.Caches = []string{"go"}
	for name, mk := range map[string]func(string) error{
		"fifo":    func(p string) error { return syscall.Mkfifo(p, 0o600) },
		"symlink": func(p string) error { return os.Symlink("/dev/zero", p) },
	} {
		t.Run(name, func(t *testing.T) {
			tree := t.TempDir()
			if err := mk(filepath.Join(tree, "go.mod")); err != nil {
				t.Skipf("cannot create the entry here: %v", err)
			}
			if _, _, err := goDownloadNeeded(cfg, tree, filepath.Join(t.TempDir(), "stamp"), true); err == nil {
				t.Error("accepted a non-regular go.mod")
			}
		})
	}
}

// A module file over the cap is refused, not hashed truncated: two versions
// differing only after the cap would otherwise share a stamp and skip a
// needed download.
func TestGoDownloadNeededRefusesOversizedModuleFiles(t *testing.T) {
	cfg := config.Defaults()
	cfg.Network = "allowlist"
	cfg.Caches = []string{"go"}
	tree := t.TempDir()
	if err := os.WriteFile(filepath.Join(tree, "go.mod"), []byte("module x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(filepath.Join(tree, "go.sum"))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(64<<20 + 1); err != nil { // sparse
		t.Fatal(err)
	}
	_ = f.Close()
	if _, _, err := goDownloadNeeded(cfg, tree, filepath.Join(t.TempDir(), "stamp"), true); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Errorf("oversized go.sum: err = %v, want a too-large error", err)
	}
}

// Two starts of one project can both plan a download before either runs it
// (each start holds only its own sandbox lock). The download step runs under
// a project-wide lock and re-checks the record there, so the second start
// does not write the shared module cache again once the first has finished
// the same download.
func TestGoDownloadStepsOfOneProjectDoNotRepeat(t *testing.T) {
	tree := t.TempDir()
	if err := os.WriteFile(filepath.Join(tree, "go.mod"), []byte("module x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f := &applecontainertest.Fake{Handler: func(args []string) applecontainertest.Result {
		if args[0] == "list" {
			return applecontainertest.Result{Out: "[]"}
		}
		return applecontainertest.Result{}
	}}
	e := &env{
		paths: paths.Paths{DataDir: t.TempDir(), RuntimeDir: t.TempDir()},
		proj:  project.Project{ID: "proj-12345678", Root: tree},
		pm:    applecontainer.Client{R: f, HostOS: "darwin", HostArch: "arm64", HostVersion: "26.7.3"},
	}
	cfg := config.Config{Network: "allowlist", Caches: []string{"go"}}
	ctx := context.Background()
	first := e.goDownload(ctx, cfg, tree, "img", mounts.Plan{}, 1000, 1000, "net")
	if first == nil {
		t.Fatalf("first start planned no download")
	}
	second := e.goDownload(ctx, cfg, tree, "img", mounts.Plan{}, 1000, 1000, "net")
	if second == nil {
		t.Fatalf("second start planned no download")
	}
	if err := first(); err != nil {
		t.Fatal(err)
	}
	runs := len(f.CallsWith("run"))
	if runs != 1 {
		t.Fatalf("first step ran %d downloads, want 1", runs)
	}
	if err := second(); err != nil {
		t.Fatal(err)
	}
	if got := len(f.CallsWith("run")); got != runs {
		t.Errorf("second step downloaded again (%d runs) after the first finished the same download", got)
	}
}
