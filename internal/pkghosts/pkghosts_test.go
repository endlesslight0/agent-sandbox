package pkghosts

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// names renders hosts as "name<sources>" lines, shared ones marked.
func names(hs []Host) string {
	var b strings.Builder
	for _, h := range hs {
		b.WriteString(h.Name)
		if h.Shared {
			b.WriteString(" (shared)")
		}
		b.WriteString(" <" + strings.Join(h.Sources, ", ") + ">\n")
	}
	return b.String()
}

func TestScanFindsDeclaredHosts(t *testing.T) {
	root := t.TempDir()
	write(t, root, ".git/config", `[remote "origin"]
	url = https://git.example.com/team/app.git
[remote "fork"]
	url = git@github.com:me/app.git
[remote "local"]
	url = /srv/git/app.git
`)
	write(t, root, ".gitmodules", `[submodule "lib"]
	path = lib
	url = https://Code.Example.org:8443/lib.git
`)
	write(t, root, ".npmrc", "registry=https://npm.corp.example/\n@acme:registry=https://acme.jfrog.example/api/npm/\n//npm.corp.example/:_authToken=${TOKEN}\n")
	write(t, root, "package.json", `{"dependencies": {"left-pad": "^1.0.0", "x": "git+https://git.example.com/x.git", "y": "github:me/y", "z": "https://tarballs.example.net/z.tgz", "local": "file:../local"}}`)
	write(t, root, "package-lock.json", `{"packages": {"node_modules/a": {"resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz"}, "node_modules/b": {"resolved": "https://npm.corp.example/b/-/b-1.tgz"}}}`)
	write(t, root, "requirements.txt", "--index-url https://pypi.corp.example/simple\n--extra-index-url=https://extra.example.com/simple\nrequests==2.0\nfoo @ git+https://git.example.com/foo.git\n# --index-url https://commented.example\n")
	write(t, root, "requirements/dev.txt", "-i https://dev-index.example/simple\n")
	write(t, root, "pyproject.toml", `[project]
name = "app"
[project.urls]
Homepage = "https://homepage.example.com"
[[tool.poetry.source]]
name = "corp"
url = "https://poetry.corp.example/simple"
[[tool.uv.index]]
url = "https://uv.corp.example/simple"
`)

	got, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	want := `acme.jfrog.example <.npmrc>
code.example.org <.gitmodules>
dev-index.example <requirements/dev.txt>
extra.example.com <requirements.txt>
git.example.com <.git/config, package.json, requirements.txt>
github.com (shared) <.git/config, package.json>
npm.corp.example <.npmrc, package-lock.json>
poetry.corp.example <pyproject.toml>
pypi.corp.example <requirements.txt>
registry.npmjs.org <package-lock.json>
tarballs.example.net <package.json>
uv.corp.example <pyproject.toml>
`
	if names(got) != want {
		t.Errorf("Scan =\n%s\nwant\n%s", names(got), want)
	}
}

// The project is the agent's: files that are symlinks (to ~/.ssh, say) are
// never read, and junk never becomes a host.
func TestScanIgnoresSymlinksAndJunk(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	write(t, outside, "secret", "registry=https://leak.example/\n")
	if err := os.Symlink(filepath.Join(outside, "secret"), filepath.Join(root, ".npmrc")); err != nil {
		t.Fatal(err)
	}
	write(t, root, "requirements.txt", "-i https://127.0.0.1/simple\n-i https://localhost:3141/simple\n-i https://UPPER.Example/x\n-i https://bad_host!/x\n-i https://[::1]/x\n")
	got, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	if names(got) != "upper.example <requirements.txt>\n" {
		t.Errorf("Scan = %q", names(got))
	}
}

func TestScanEmptyProject(t *testing.T) {
	got, err := Scan(t.TempDir())
	if err != nil || len(got) != 0 {
		t.Fatalf("Scan = %v, %v", got, err)
	}
}

func TestShared(t *testing.T) {
	for h, want := range map[string]bool{
		"github.com": true, "codeload.github.com": true, "gitlab.com": true, "bitbucket.org": true,
		"storage.googleapis.com": true, "bucket.s3.amazonaws.com": true, "x.blob.core.windows.net": true,
		"git.example.com": false, "npm.corp.example": false, "notgithub.com": false,
	} {
		if got := Shared(h); got != want {
			t.Errorf("Shared(%q) = %v", h, got)
		}
	}
}

// A symlinked parent directory is never followed either: an agent-made
// requirements -> ~/somewhere must not make init read host files outside
// the project (spec 4.5, component-wise no-follow).
func TestScanIgnoresSymlinkedParentDirs(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	write(t, outside, "leak.txt", "-i https://leak.example/simple\n")
	if err := os.Symlink(outside, filepath.Join(root, "requirements")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, ".git")); err != nil {
		t.Fatal(err)
	}
	write(t, outside, "config", "[remote \"origin\"]\n\turl = https://leak-git.example/x.git\n")
	got, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Errorf("Scan read through a symlinked directory: %q", names(got))
	}
}

// In a linked worktree .git is a gitdir file; the remotes live in the
// common dir's config, which is scanned too (spec 4.5).
func TestScanLinkedWorktreeRemotes(t *testing.T) {
	main := t.TempDir()
	write(t, main, ".git/config", "[remote \"origin\"]\n\turl = https://git.wt.example/team/app.git\n")
	write(t, main, ".git/worktrees/wt/commondir", "../..\n")
	root := t.TempDir()
	write(t, root, ".git", "gitdir: "+filepath.Join(main, ".git", "worktrees", "wt")+"\n")
	got, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	want := "git.wt.example <" + filepath.Join(main, ".git", "config") + ">\n"
	if names(got) != want {
		t.Errorf("Scan = %q, want %q", names(got), want)
	}
}
