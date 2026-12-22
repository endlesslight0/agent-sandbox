package selfbin

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStage(t *testing.T) {
	src := filepath.Join(t.TempDir(), "agent-sandbox")
	if err := os.WriteFile(src, []byte("v1"), 0o700); err != nil {
		t.Fatal(err)
	}
	data := t.TempDir()

	path, hash, err := Stage(src, data)
	if err != nil {
		t.Fatal(err)
	}
	if len(hash) != 64 || path != filepath.Join(data, "bin", hash[:16], "agent-sandbox") {
		t.Fatalf("Stage = %q, %q", path, hash)
	}
	b, err := os.ReadFile(path)
	if err != nil || string(b) != "v1" {
		t.Fatalf("copy = %q, %v", b, err)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o755 {
		t.Errorf("mode = %v", fi.Mode())
	}

	again, hash2, err := Stage(src, data)
	if err != nil || again != path || hash2 != hash {
		t.Errorf("restaging the same binary: %q, %q, %v", again, hash2, err)
	}

	// An old copy of another version is pruned; a recent one is kept.
	old := filepath.Join(data, "bin", "0000000000000000")
	recent := filepath.Join(data, "bin", "1111111111111111")
	for _, d := range []string{old, recent} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	past := time.Now().Add(-48 * time.Hour)
	if err := os.Chtimes(old, past, past); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(src, []byte("v2"), 0o700); err != nil {
		t.Fatal(err)
	}
	path2, _, err := Stage(src, data)
	if err != nil || path2 == path {
		t.Fatalf("new version: %q, %v", path2, err)
	}
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Error("old copy not pruned")
	}
	if _, err := os.Stat(recent); err != nil {
		t.Error("recent copy pruned")
	}
	if _, err := os.Stat(path); err != nil {
		t.Error("the previous version, still recent, was pruned")
	}
}

// On macOS the staged binary is the embedded linux/arm64 build, not the
// running Mach-O executable: inject the bytes.
func TestStageBytes(t *testing.T) {
	data := []byte("\x7fELFfake-linux-binary")
	dir := t.TempDir()
	path, hash, err := StageBytes(data, dir)
	if err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256(data)
	if hash != hex.EncodeToString(want[:]) {
		t.Errorf("hash = %q", hash)
	}
	if path != filepath.Join(dir, "bin", hash[:16], "agent-sandbox") {
		t.Errorf("path = %q", path)
	}
	b, err := os.ReadFile(path)
	if err != nil || string(b) != string(data) {
		t.Fatalf("copy = %q, %v", b, err)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o755 {
		t.Errorf("mode = %v", fi.Mode())
	}
	again, hash2, err := StageBytes(data, dir)
	if err != nil || again != path || hash2 != hash {
		t.Errorf("restaging: %q, %q, %v", again, hash2, err)
	}
}

func TestStageKeepsLiveHashesAndHonoursSkipPrune(t *testing.T) {
	src := filepath.Join(t.TempDir(), "agent-sandbox")
	if err := os.WriteFile(src, []byte("v1"), 0o700); err != nil {
		t.Fatal(err)
	}
	data := t.TempDir()
	oldDir := filepath.Join(data, "bin", "aaaaaaaaaaaaaaaa")
	otherDir := filepath.Join(data, "bin", "bbbbbbbbbbbbbbbb")
	for _, d := range []string{oldDir, otherDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
		past := time.Now().Add(-48 * time.Hour)
		if err := os.Chtimes(d, past, past); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(src, []byte("v2"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Stage(src, data, StageOptions{Keep: []string{"aaaaaaaaaaaaaaaa" + strings.Repeat("0", 48)}}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(oldDir); err != nil {
		t.Errorf("live hash directory pruned: %v", err)
	}
	if _, err := os.Stat(otherDir); !os.IsNotExist(err) {
		t.Errorf("unreferenced old directory survived: %v", err)
	}
	// SkipPrune keeps every old directory, e.g. when containers cannot be listed.
	otherDir2 := filepath.Join(data, "bin", "cccccccccccccccc")
	if err := os.MkdirAll(otherDir2, 0o700); err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-48 * time.Hour)
	if err := os.Chtimes(otherDir2, past, past); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(src, []byte("v3"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Stage(src, data, StageOptions{SkipPrune: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(otherDir2); err != nil {
		t.Errorf("SkipPrune pruned an old directory: %v", err)
	}
}

func TestStageKeepsAllOnShortKeepHash(t *testing.T) {
	src := filepath.Join(t.TempDir(), "agent-sandbox")
	if err := os.WriteFile(src, []byte("new"), 0o700); err != nil {
		t.Fatal(err)
	}
	data := t.TempDir()
	oldDir := filepath.Join(data, "bin", "eeeeeeeeeeeeeeee")
	if err := os.MkdirAll(oldDir, 0o700); err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-48 * time.Hour)
	if err := os.Chtimes(oldDir, past, past); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Stage(src, data, StageOptions{Keep: []string{"short"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(oldDir); err != nil {
		t.Errorf("unrecognised keep hash pruned an old directory: %v", err)
	}
}

func TestStageBytesHonoursKeepOptions(t *testing.T) {
	data := t.TempDir()
	oldDir := filepath.Join(data, "bin", "dddddddddddddddd")
	if err := os.MkdirAll(oldDir, 0o700); err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-48 * time.Hour)
	if err := os.Chtimes(oldDir, past, past); err != nil {
		t.Fatal(err)
	}
	if _, _, err := StageBytes([]byte("new-binary"), data, StageOptions{
		Keep: []string{"dddddddddddddddd" + strings.Repeat("e", 48)},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(oldDir); err != nil {
		t.Errorf("StageBytes pruned a live hash: %v", err)
	}
}
