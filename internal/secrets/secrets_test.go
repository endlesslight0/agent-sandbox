package secrets

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}

func TestKeys(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secrets.env")
	write(t, path, "# comment\nCLAUDE_CODE_OAUTH_TOKEN=x\nOPENCODE_API_KEY=y\n", 0o600)
	keys, err := Keys(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 2 || keys[0] != "CLAUDE_CODE_OAUTH_TOKEN" || keys[1] != "OPENCODE_API_KEY" {
		t.Errorf("Keys = %q", keys)
	}
	if keys, err := Keys(filepath.Join(t.TempDir(), "missing")); err != nil || keys != nil {
		t.Errorf("missing Keys = %q, %v", keys, err)
	}
}

func TestSetAddReplaceAndComments(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config", "secrets.env")
	if err := Set(path, "A", "1"); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	if string(b) != "A=1\n" {
		t.Fatalf("content = %q", b)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v", fi.Mode())
	}
	if fi, _ := os.Stat(filepath.Dir(path)); fi.Mode().Perm() != 0o700 {
		t.Errorf("dir mode = %v", fi.Mode())
	}
	if err := Set(path, "B", "two words"); err != nil {
		t.Fatal(err)
	}
	write(t, path, "# keep me\nA=old\nB=two words\nA=duplicate\n", 0o644)
	if err := Set(path, "A", "new"); err != nil {
		t.Fatal(err)
	}
	b, _ = os.ReadFile(path)
	if want := "# keep me\nA=new\nB=two words\n"; string(b) != want {
		t.Errorf("content = %q, want %q", b, want)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("rewritten mode = %v", fi.Mode())
	}
}

func TestRemove(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secrets.env")
	write(t, path, "# c\nA=1\nB=2\n", 0o600)
	if err := Remove(path, "A"); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	if string(b) != "# c\nB=2\n" {
		t.Errorf("content = %q", b)
	}
	if err := Remove(path, "missing"); err != nil {
		t.Errorf("remove missing: %v", err)
	}
}

func TestSetRefusesSymlinks(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	write(t, target, "A=1\n", 0o600)
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := Set(link, "A", "2"); err == nil {
		t.Error("symlinked secrets file accepted")
	}
	if b, _ := os.ReadFile(target); string(b) != "A=1\n" {
		t.Error("symlink target modified")
	}
	realDir := filepath.Join(dir, "real")
	if err := os.Mkdir(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(dir, "linkdir")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatal(err)
	}
	if err := Set(filepath.Join(linkDir, "secrets.env"), "A", "1"); err == nil {
		t.Error("symlinked parent accepted")
	}
}

func TestSetRefusesBadInput(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secrets.env")
	for name, kv := range map[string][2]string{
		"newline value": {"A", "x\ny"},
		"newline key":   {"A\nB", "x"},
		"equals key":    {"A=B", "x"},
		"empty key":     {"", "x"},
		"carriage":      {"A", "x\ry"},
	} {
		key, value := kv[0], kv[1]
		if err := Set(path, key, value); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Error("a refused Set created the file")
	}
}

func TestSetValueNotInError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secrets.env")
	const secret = "sk-ant-oat01-super-secret"
	if err := os.MkdirAll(path, 0o700); err != nil {
		t.Fatal(err) // make Set fail on a directory path
	}
	err := Set(path, "CLAUDE_CODE_OAUTH_TOKEN", secret)
	if err == nil {
		t.Fatal("expected error")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatal("error contains the secret value")
	}
}

func TestSetFailureLeavesTheFileUntouched(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can write in a read-only directory")
	}
	dir := filepath.Join(t.TempDir(), "cfg")
	path := filepath.Join(dir, "secrets.env")
	if err := Set(path, "A", "one"); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(dir, 0o700) }()
	if err := Set(path, "A", "two"); err == nil {
		t.Fatal("write to a read-only directory succeeded")
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) {
		t.Errorf("failed write changed the file: %q", after)
	}
}

func TestGet(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secrets.env")
	if err := Set(path, "A", "one"); err != nil {
		t.Fatal(err)
	}
	if err := Set(path, "B", "two"); err != nil {
		t.Fatal(err)
	}
	if got, err := Get(path, "A"); err != nil || got != "one" {
		t.Errorf("Get A = %q, %v", got, err)
	}
	if _, err := Get(path, "MISSING"); err == nil || !strings.Contains(err.Error(), "MISSING") {
		t.Errorf("missing Get = %v", err)
	}
	if _, err := Get(filepath.Join(t.TempDir(), "nope"), "A"); err == nil {
		t.Error("Get on a missing file succeeded")
	}
}

func TestGetRefusesSymlink(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real.env")
	if err := Set(real, "A", "one"); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "secrets.env")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Get(link, "A"); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Errorf("Get symlink = %v", err)
	}
}

func TestKeysBadName(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secrets.env")
	write(t, path, "GOOD=1\nBAD:NAME=value\n", 0o600)
	_, err := Keys(path)
	if err == nil || !strings.Contains(err.Error(), "BAD:NAME") || !strings.Contains(err.Error(), ":2:") {
		t.Errorf("err = %v", err)
	}
	if err != nil && strings.Contains(err.Error(), "value") {
		t.Errorf("error contains the value: %v", err)
	}
}

func TestGetPreservesSpacesAndEquals(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secrets.env")
	if err := Set(path, "A", "  value with = inside  "); err != nil {
		t.Fatal(err)
	}
	got, err := Get(path, "A")
	if err != nil || got != "  value with = inside  " {
		t.Errorf("Get = %q, %v", got, err)
	}
}
