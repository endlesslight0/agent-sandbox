//go:build darwin

package hostgit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"k8c.io/agent-sandbox/internal/hostfs"
)

func darwinDataAlias(path string) (string, bool) {
	if _, err := os.Stat("/System/Volumes/Data"); err != nil {
		return "", false
	}
	alias := "/System/Volumes/Data" + path
	a, errA := os.Stat(path)
	b, errB := os.Stat(alias)
	if errA != nil || errB != nil || !os.SameFile(a, b) {
		return "", false
	}
	return alias, true
}

// On macOS a hooksPath or include written with another case or the
// /System/Volumes/Data firmlink spelling is still inside the project and
// must be protected.
func TestHooksAndIncludesAliasesDarwin(t *testing.T) {
	base, err := os.MkdirTemp(os.Getenv("HOME"), ".asb-git-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	if base, err = filepath.EvalSymlinks(base); err != nil {
		t.Fatal(err)
	}
	if cs, err := hostfs.CaseSensitive(base); err != nil {
		t.Fatal(err)
	} else if cs {
		t.Skip("home is on a case-sensitive volume")
	}
	home := filepath.Join(base, "Home")
	root := filepath.Join(home, "Src", "Proj")
	for _, d := range []string{
		filepath.Join(root, ".git"),
		filepath.Join(root, "Hooks"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "inc.conf"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	aliasRoot := filepath.Join(filepath.Dir(home), strings.ToLower("Home"), "src", "proj")
	cfgPath := filepath.Join(root, ".git", "config")
	cfgBody := "[core]\n\thooksPath = " + aliasRoot + "/hooks\n" +
		"[include]\n\tpath = " + aliasRoot + "/INC.CONF\n"
	if err := os.WriteFile(cfgPath, []byte(cfgBody), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := ParseFiles(home, cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := HooksPathsInside(cfg, root, home); err != nil || !cmp.Equal(got, []string{"Hooks"}) {
		t.Errorf("case-alias hooksPath = %q, %v, want [Hooks]", got, err)
	}
	if got, err := IncludesInside(cfg, root); err != nil || !cmp.Equal(got, []string{"inc.conf"}) {
		t.Errorf("case-alias include = %q, %v, want [inc.conf]", got, err)
	}

	// Firmlink spelling.
	if alias, ok := darwinDataAlias(root); ok {
		cfgPath2 := filepath.Join(root, ".git", "config2")
		body2 := "[core]\n\thooksPath = " + alias + "/Hooks\n" +
			"[include]\n\tpath = " + alias + "/inc.conf\n"
		if err := os.WriteFile(cfgPath2, []byte(body2), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg2, err := ParseFiles(home, cfgPath2)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := HooksPathsInside(cfg2, root, home); err != nil || !cmp.Equal(got, []string{"Hooks"}) {
			t.Errorf("firmlink hooksPath = %q, %v, want [Hooks]", got, err)
		}
		if got, err := IncludesInside(cfg2, root); err != nil || !cmp.Equal(got, []string{"inc.conf"}) {
			t.Errorf("firmlink include = %q, %v, want [inc.conf]", got, err)
		}
	}

	// The alias prefix before the one allowed `..` after .git is still
	// canonicalized, so the path stays inside the project.
	cfgPath3 := filepath.Join(root, ".git", "config3")
	body3 := "[core]\n\thooksPath = " + aliasRoot + "/.git/../Hooks\n" +
		"[include]\n\tpath = " + aliasRoot + "/.git/../inc.conf\n"
	if err := os.WriteFile(cfgPath3, []byte(body3), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg3, err := ParseFiles(home, cfgPath3)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := HooksPathsInside(cfg3, root, home); err != nil || !cmp.Equal(got, []string{"Hooks"}) {
		t.Errorf("alias prefix before .. hooksPath = %q, %v, want [Hooks]", got, err)
	}
	if got, err := IncludesInside(cfg3, root); err != nil || !cmp.Equal(got, []string{"inc.conf"}) {
		t.Errorf("alias prefix before .. include = %q, %v, want [inc.conf]", got, err)
	}
}
