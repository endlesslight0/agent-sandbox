package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"k8c.io/agent-sandbox/internal/mounts"
	"k8c.io/agent-sandbox/internal/paths"
	"k8c.io/agent-sandbox/internal/project"
	"k8c.io/agent-sandbox/internal/trust"
)

func TestGitIncludes(t *testing.T) {
	tree, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tree, ".gitconfig"), []byte("[user]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(tree, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	// A compare pass creates nothing: the include is returned but the
	// missing path is left for the prepare pass.
	got, err := gitIncludes([]string{"conf/new.inc"}, tree, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff([]string{"conf/new.inc"}, got); diff != "" {
		t.Errorf("compare pass (-want +got):\n%s", diff)
	}
	if _, err := os.Stat(filepath.Join(tree, "conf", "new.inc")); err == nil {
		t.Error("compare pass created a missing include")
	}

	got, err = gitIncludes([]string{".gitconfig", "conf/new.inc", ".git/local.inc"}, tree, []string{".git"}, true)
	if err != nil {
		t.Fatal(err)
	}
	// Covered by the .git entry: neither returned nor created.
	if diff := cmp.Diff([]string{".gitconfig", "conf/new.inc"}, got); diff != "" {
		t.Errorf("(-want +got):\n%s", diff)
	}
	if b, err := os.ReadFile(filepath.Join(tree, ".gitconfig")); err != nil || string(b) != "[user]\n" {
		t.Errorf("existing include changed: %q, %v", b, err)
	}
	if fi, err := os.Stat(filepath.Join(tree, "conf", "new.inc")); err != nil || fi.Size() != 0 {
		t.Errorf("missing include not created empty: %v", err)
	}
	if _, err := os.Stat(filepath.Join(tree, ".git", "local.inc")); err == nil {
		t.Error("created a path under a covered deny-list entry")
	}

	// A missing deny-list entry is materialized by creating the include under
	// it; the entry then exists, is overlaid, and covers the include, so the
	// include is not mounted a second time. Both passes give the same plan.
	for _, prepare := range []bool{false, true, false} {
		got, err = gitIncludes([]string{"ro/git.inc"}, tree, []string{"ro"}, prepare)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 0 {
			t.Errorf("include under a missing covering entry (prepare=%v) = %q, want none", prepare, got)
		}
	}
	if _, err := os.Stat(filepath.Join(tree, "ro", "git.inc")); err != nil {
		t.Errorf("include under a missing deny-list entry not created: %v", err)
	}
	if present, err := mounts.ResolveDeny(tree, []string{"ro"}); err != nil || !cmp.Equal(present, []string{"ro"}) {
		t.Errorf("ResolveDeny after creating include = %q, %v; want [ro]", present, err)
	}

	// A symlink below an existing covering entry is refused: the overlay
	// would follow it.
	if err := os.Mkdir(filepath.Join(tree, ".vscode"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(tree, "conf"), filepath.Join(tree, ".vscode", "link")); err != nil {
		t.Fatal(err)
	}
	if _, err := gitIncludes([]string{".vscode/link/new.inc"}, tree, []string{".vscode"}, true); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Errorf("include through a symlink under a covered entry: err = %v", err)
	}

	// A dangling symlink is refused too, as leaf or as a parent.
	if err := os.Symlink("../missing", filepath.Join(tree, ".vscode", "dangling")); err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{".vscode/dangling", ".vscode/dangling/new.inc"} {
		if _, err := gitIncludes([]string{rel}, tree, []string{".vscode"}, false); err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Errorf("include through dangling symlink %s: err = %v", rel, err)
		}
	}

	if err := os.Symlink(t.TempDir(), filepath.Join(tree, "linked")); err != nil {
		t.Fatal(err)
	}
	if _, err := gitIncludes([]string{"linked/x.inc"}, tree, nil, true); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Errorf("symlinked include: err = %v", err)
	}
}

func TestProjectConfigIsTheApprovedSnapshot(t *testing.T) {
	e := &env{paths: paths.Paths{DataDir: "/data"}, proj: project.Project{Root: "/proj", ID: "p1"}}
	if got := e.projectConfig(trust.Trusted); got != "/data/trust/p1/snapshot/config.toml" {
		t.Errorf("trusted: %q", got)
	}
	// Implicit: .agent-sandbox/ was absent at the check; a config that
	// appears later is unapproved.
	if got := e.projectConfig(trust.Implicit); got != "" {
		t.Errorf("implicit: %q", got)
	}
}
