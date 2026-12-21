package initd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// _ready is the wrapper's readiness probe (spec 4.2): 0 for a non-empty
// regular ready file, 1 while it is missing or still empty, 2 when it cannot
// be checked or is not a regular file.
func TestReadyMain(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ready")
	var log strings.Builder
	if code := ReadyMain(path, &log); code != 1 {
		t.Errorf("missing: %d, want 1", code)
	}
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if code := ReadyMain(path, &log); code != 1 {
		t.Errorf("empty: %d, want 1", code)
	}
	if err := os.WriteFile(path, []byte("ok\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code := ReadyMain(path, &log); code != 0 {
		t.Errorf("ready: %d, want 0", code)
	}
	// The probe only Lstats, so the file's own mode does not matter once the
	// directory is searchable (a restrictive umask can make it 0600).
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if code := ReadyMain(path, &log); code != 0 {
		t.Errorf("0600 ready file: %d, want 0", code)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if code := ReadyMain(link, &log); code != 2 {
		t.Errorf("symlink: %d, want 2", code)
	}
	if code := ReadyMain(filepath.Join(path, "x"), &log); code != 2 {
		t.Errorf("not a directory: %d, want 2", code)
	}
	// An unsearchable directory may be mid-setup: retry, do not fail fast.
	if os.Getuid() != 0 {
		locked := filepath.Join(dir, "locked")
		if err := os.Mkdir(locked, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(locked, "ready"), []byte("ok\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(locked, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })
		if code := ReadyMain(filepath.Join(locked, "ready"), &log); code != 1 {
			t.Errorf("unsearchable parent: %d, want 1", code)
		}
	}
	if !strings.Contains(log.String(), "agent-sandbox _ready: ") {
		t.Errorf("log %q lacks the error lines", log.String())
	}
}
