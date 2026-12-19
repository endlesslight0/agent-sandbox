package app

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"k8c.io/agent-sandbox/internal/config"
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
