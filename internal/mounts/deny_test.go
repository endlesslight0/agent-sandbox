package mounts

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

func TestDenyList(t *testing.T) {
	got := DenyList([]string{".githooks", ".git"}, []string{"secrets/", "scripts/./hooks"})
	for _, want := range []string{".git", ".envrc", ".claude/hooks", ".husky", "mise.toml", ".githooks", "secrets", "scripts/hooks"} {
		if !slices.Contains(got, want) {
			t.Errorf("DenyList lacks %q", want)
		}
	}
	if n := len(got) - len(slices.Compact(slices.Sorted(slices.Values(got)))); n != 0 {
		t.Errorf("%d duplicates in %q", n, got)
	}
}

func TestResolveDeny(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{".git", ".claude", ".vscode"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{".envrc", ".claude/settings.json", "notadir"} {
		if err := os.WriteFile(filepath.Join(root, f), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := ResolveDeny(root, []string{".git", ".envrc", ".claude/settings.json", ".claude/hooks", ".vscode", ".idea", "notadir/x"})
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff([]string{".git", ".envrc", ".claude/settings.json", ".vscode"}, got); diff != "" {
		t.Errorf("(-want +got):\n%s", diff)
	}
	// Entries are returned cleaned.
	if got, err := ResolveDeny(root, []string{"./.claude//settings.json"}); err != nil || !cmp.Equal(got, []string{".claude/settings.json"}) {
		t.Errorf("ResolveDeny(unclean) = %q, %v", got, err)
	}
	for _, outside := range []string{"../outside", ".", "..", "/etc/passwd", "a/../../x"} {
		if _, err := ResolveDeny(root, []string{outside}); err == nil || !strings.Contains(err.Error(), "outside the project root") {
			t.Errorf("ResolveDeny(%q) = %v, want an outside-the-root error", outside, err)
		}
	}
}

func TestResolveDenyRefusesSymlinks(t *testing.T) {
	outside := t.TempDir()
	secret := filepath.Join(outside, "id_ed25519")
	if err := os.WriteFile(secret, []byte("key"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, setup := range map[string]func(root string) error{
		"file symlink": func(root string) error { return os.Symlink(secret, filepath.Join(root, ".envrc")) },
		"dir symlink":  func(root string) error { return os.Symlink(outside, filepath.Join(root, ".vscode")) },
		"parent symlink": func(root string) error {
			if err := os.WriteFile(filepath.Join(outside, "settings.json"), nil, 0o644); err != nil {
				return err
			}
			return os.Symlink(outside, filepath.Join(root, ".claude"))
		},
		"dangling symlink": func(root string) error { return os.Symlink("/nonexistent", filepath.Join(root, ".mcp.json")) },
		// The agent could create the target later; host tools would then
		// read .claude/settings.json through the link.
		"dangling parent symlink": func(root string) error { return os.Symlink("missing", filepath.Join(root, ".claude")) },
	} {
		root, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		if err := setup(root); err != nil {
			t.Fatal(err)
		}
		_, err = ResolveDeny(root, DenyList())
		if err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

// The error names the symlinked component, not the deny entry under it.
func TestResolveDenyNamesSymlinkedComponent(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), filepath.Join(root, ".claude")); err != nil {
		t.Fatal(err)
	}
	_, err = ResolveDeny(root, []string{".claude/settings.json"})
	if want := filepath.Join(root, ".claude") + " is a symlink"; err == nil || !strings.HasPrefix(err.Error(), want) {
		t.Errorf("err = %v, want prefix %q", err, want)
	}
}
