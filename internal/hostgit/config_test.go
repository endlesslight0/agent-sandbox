package hostgit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestParse(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config")
	write(t, cfg, `# comment
[core]
	bare = false
	hooksPath = .githooks ; trailing comment
	fsmonitor
[Core]
	HooksPath = "with space/hooks" # another
[remote "Origin"]
	url = https://example.com/x.git
[extensions]
	refStorage = reftable
[branch.main]
	merge = refs/heads/main
[alias]
	long = log \
		--oneline
	q = "a \"quoted\" \\ value"
[include]
	path = inc.conf
`)
	write(t, filepath.Join(dir, "inc.conf"), "[core]\n\thooksPath = from-include\n[include]\n\tpath = missing.conf\n")

	c, err := ParseFiles("/home/u", cfg)
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff([]string{".githooks", "with space/hooks", "from-include"}, c.All("core.hookspath")); diff != "" {
		t.Errorf("hooksPath (-want +got):\n%s", diff)
	}
	for key, want := range map[string]string{
		"core.fsmonitor":        "true",
		"remote.Origin.url":     "https://example.com/x.git",
		"extensions.refstorage": "reftable",
		"branch.main.merge":     "refs/heads/main",
		"alias.long":            "log \t\t--oneline", // git keeps internal whitespace verbatim
		"alias.q":               `a "quoted" \ value`,
	} {
		if got, ok := c.Get(key); !ok || got != want {
			t.Errorf("%s = %q, %v; want %q", key, got, ok, want)
		}
	}
	if _, ok := c.Get("remote.origin.url"); ok {
		t.Error("quoted subsections are case-sensitive")
	}
}

func TestIncludeIfAndHome(t *testing.T) {
	home := t.TempDir()
	write(t, filepath.Join(home, "extra.conf"), "[core]\n\thooksPath = ~/hooks\n")
	cfg := filepath.Join(t.TempDir(), "config")
	write(t, cfg, "[includeIf \"gitdir:~/src/\"]\n\tpath = ~/extra.conf\n")
	c, err := ParseFiles(home, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := c.Get("core.hooksPath"); got != "~/hooks" {
		t.Errorf("hooksPath = %q", got)
	}
}

// A relative include in an included file resolves against that file's path
// as written, like git does: `dotfiles/../work` follows the dotfiles
// symlink, so cleaning it would read another file.
func TestNestedIncludeAfterSymlinkDotDot(t *testing.T) {
	home := t.TempDir()
	synced := t.TempDir()
	write(t, filepath.Join(synced, "work", "gitconfig"), "[include]\n\tpath = proj.inc\n")
	write(t, filepath.Join(synced, "work", "proj.inc"), "[core]\n\thooksPath = /real\n")
	write(t, filepath.Join(home, "work", "proj.inc"), "[core]\n\thooksPath = /decoy\n")
	if err := os.Mkdir(filepath.Join(synced, "dotfiles"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(synced, "dotfiles"), filepath.Join(home, "dotfiles")); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(home, ".gitconfig")
	write(t, cfg, "[include]\n\tpath = ~/dotfiles/../work/gitconfig\n")
	c, err := ParseFiles(home, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff([]string{"/real"}, c.All("core.hooksPath")); diff != "" {
		t.Errorf("hooksPath (-want +got):\n%s", diff)
	}
}

func TestIncludeLoop(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "a"), "[include]\n\tpath = b\n")
	write(t, filepath.Join(dir, "b"), "[include]\n\tpath = a\n")
	if _, err := ParseFiles("/h", filepath.Join(dir, "a")); err == nil {
		t.Error("include loop not detected")
	}
}

func TestParseErrors(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{
		"unterminated": "[core\n",
		"no section":   "key = value\n",
	} {
		p := filepath.Join(dir, name)
		write(t, p, content)
		if _, err := ParseFiles("/h", p); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestGitDirs(t *testing.T) {
	base := t.TempDir()

	plain := filepath.Join(base, "plain")
	write(t, filepath.Join(plain, ".git", "config"), "")
	if g, c, ok, err := GitDirs(plain); !ok || err != nil || g != filepath.Join(plain, ".git") || c != g {
		t.Errorf("plain: %q %q %v %v", g, c, ok, err)
	}

	main := filepath.Join(base, "main")
	wtGit := filepath.Join(main, ".git", "worktrees", "wt")
	write(t, filepath.Join(wtGit, "commondir"), "../..\n")
	wt := filepath.Join(base, "wt")
	write(t, filepath.Join(wt, ".git"), "gitdir: "+wtGit+"\n")
	if g, c, ok, err := GitDirs(wt); !ok || err != nil || g != wtGit || c != filepath.Join(main, ".git") {
		t.Errorf("worktree: %q %q %v %v", g, c, ok, err)
	}

	sub := filepath.Join(main, "sub")
	write(t, filepath.Join(main, ".git", "modules", "sub", "config"), "")
	write(t, filepath.Join(sub, ".git"), "gitdir: ../.git/modules/sub\n")
	if g, _, ok, err := GitDirs(sub); !ok || err != nil || g != filepath.Join(main, ".git", "modules", "sub") {
		t.Errorf("submodule: %q %v %v", g, ok, err)
	}

	if _, _, ok, err := GitDirs(filepath.Join(base, "none")); ok || err != nil {
		t.Errorf("no .git: %v %v", ok, err)
	}
	bad := filepath.Join(base, "bad")
	write(t, filepath.Join(bad, ".git"), "nonsense\n")
	if _, _, _, err := GitDirs(bad); err == nil {
		t.Error("bad .git file accepted")
	}
}

func TestRepoConfigAndHooksPaths(t *testing.T) {
	home := t.TempDir()
	root := filepath.Join(t.TempDir(), "proj")
	write(t, filepath.Join(home, ".gitconfig"), "[core]\n\thooksPath = .husky\n")
	write(t, filepath.Join(root, ".git", "config"), "[core]\n\thooksPath = tools/hooks\n[core]\n\thooksPath = ..hooks\n[core]\n\thooksPath = /usr/share/hooks\n[core]\n\thooksPath = ~/global-hooks\n[core]\n\thooksPath = ../outside\n[core]\n\thooksPath = .\n")
	cfg, err := RepoConfig(root, Env{Home: home, ConfigHome: filepath.Join(home, ".config")})
	if err != nil {
		t.Fatal(err)
	}
	got, err := HooksPathsInside(cfg, root, home)
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff([]string{".husky", "tools/hooks", "..hooks"}, got); diff != "" {
		t.Errorf("(-want +got):\n%s", diff)
	}
}

func TestIncludesInside(t *testing.T) {
	home := t.TempDir()
	root := filepath.Join(t.TempDir(), "proj")
	write(t, filepath.Join(home, ".gitconfig"), "[include]\n\tpath = ~/extra.conf\n")
	write(t, filepath.Join(root, ".git", "config"), "[include]\n\tpath = ../.gitconfig\n[includeIf \"gitdir:/x/\"]\n\tpath = ../conf/missing.inc\n[include]\n\tpath = /etc/elsewhere\n[include]\n\tpath = local.inc\n[include]\n\tpath = ../..inc.conf\n")
	write(t, filepath.Join(root, ".gitconfig"), "[include]\n\tpath = nested.inc\n")
	cfg, err := RepoConfig(root, Env{Home: home, ConfigHome: filepath.Join(home, ".config")})
	if err != nil {
		t.Fatal(err)
	}
	// Missing targets count too; targets outside root do not.
	want := []string{".gitconfig", "nested.inc", "conf/missing.inc", ".git/local.inc", "..inc.conf"}
	got, err := IncludesInside(cfg, root)
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("(-want +got):\n%s", diff)
	}
}

// A hooksPath or include that reaches the project only through a symlink is
// inside it: host git follows the link. An in-tree path through an in-tree
// symlink is returned as written, so the caller refuses it.
func TestInsideThroughSymlinks(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(base, "proj")
	outside := filepath.Join(base, "outside")
	for _, d := range []string{root, outside} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	links := t.TempDir()
	symlink := func(target, name string) string {
		t.Helper()
		p := filepath.Join(links, name)
		if err := os.Symlink(target, p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	toRoot := symlink(root, "to-root")
	toOutside := symlink(outside, "to-outside")
	home := symlink(base, "home") // a symlinked $HOME, like /home -> /var/home
	if err := os.Symlink(outside, filepath.Join(root, "tools")); err != nil {
		t.Fatal(err)
	}
	// An outside link to the in-tree symlink: resolving stops at the root
	// even when the link's target is the in-tree symlink itself.
	toTools := symlink(filepath.Join(root, "tools"), "to-tools")
	// A `..` after a symlink is resolved against the link's target, not
	// lexically: outside/back reaches base/up/../.. = base, then proj.
	if err := os.MkdirAll(filepath.Join(outside, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "sub"), filepath.Join(base, "up")); err != nil {
		t.Fatal(err)
	}
	back := filepath.Join(outside, "back")
	if err := os.Symlink("../up/../../proj", back); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(root, ".git", "config"),
		"[core]\n\thooksPath = "+toRoot+"/abs-hooks\n"+
			"[core]\n\thooksPath = ~/proj/home-hooks\n"+
			"[core]\n\thooksPath = tools/hooks\n"+
			"[core]\n\thooksPath = "+toOutside+"/hooks\n"+
			"[core]\n\thooksPath = "+toRoot+"/tools/via-root\n"+
			"[core]\n\thooksPath = ~/proj/tools/via-home\n"+
			"[core]\n\thooksPath = "+toTools+"/via-link\n"+
			"[include]\n\tpath = "+toRoot+"/inc.conf\n"+
			"[include]\n\tpath = ~/proj/home.inc\n"+
			"[include]\n\tpath = "+toOutside+"/x.inc\n"+
			"[include]\n\tpath = "+toRoot+"/tools/via-root.inc\n"+
			"[include]\n\tpath = "+toTools+"/via-link.inc\n"+
			"[include]\n\tpath = "+back+"/back.inc\n")
	cfg, err := RepoConfig(root, Env{Home: home, ConfigHome: filepath.Join(home, ".config")})
	if err != nil {
		t.Fatal(err)
	}
	wantHooks := []string{"abs-hooks", "home-hooks", "tools/hooks", "tools/via-root", "tools/via-home", "tools/via-link"}
	gotHooks, err := HooksPathsInside(cfg, root, home)
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(wantHooks, gotHooks); diff != "" {
		t.Errorf("hooks (-want +got):\n%s", diff)
	}
	wantIncludes := []string{"inc.conf", "home.inc", "tools/via-root.inc", "tools/via-link.inc", "back.inc"}
	gotIncludes, err := IncludesInside(cfg, root)
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(wantIncludes, gotIncludes); diff != "" {
		t.Errorf("includes (-want +got):\n%s", diff)
	}
}

// A `..` is resolved the way the kernel walks it, never lexically first. At
// the root it steps out, and right after .git (always overlaid read-only)
// it is safe; anywhere else below the root the agent could turn the
// component before it into a symlink, so the path is refused.
func TestInsideDotDot(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(base, "proj")
	for _, d := range []string{filepath.Join(root, ".git"), filepath.Join(root, "tools"), filepath.Join(base, "x", "sub")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// An outside link whose target climbs back into the project through
	// an in-tree directory: proj/tools/../hooks.
	links := t.TempDir()
	viaTools := filepath.Join(links, "via-tools")
	if err := os.Symlink(root+"/tools/../hooks", viaTools); err != nil {
		t.Fatal(err)
	}
	// Lexically /links/l/../proj/hooks is outside; through the link it is
	// base/x/../proj/hooks = root/hooks.
	l := filepath.Join(links, "l")
	if err := os.Symlink(filepath.Join(base, "x"), l); err != nil {
		t.Fatal(err)
	}
	for name, tt := range map[string]struct {
		p       string
		want    string
		inside  bool
		refused bool
	}{
		"plain":                     {p: root + "/hooks", want: "hooks", inside: true},
		"dotdot at root":            {p: root + "/../proj/hooks", want: "hooks", inside: true},
		"dotdot out of root":        {p: root + "/../outside"},
		"dotdot after .git":         {p: root + "/.git/../.gitconfig", want: ".gitconfig", inside: true},
		"dotdot after dir":          {p: root + "/tools/../hooks", refused: true},
		"dotdot after missing":      {p: root + "/missing/../hooks", refused: true},
		"dotdot below .git":         {p: root + "/.git/info/../x", refused: true},
		"link target with dotdot":   {p: viaTools, refused: true},
		"dotdot after outside link": {p: l + "/../proj/hooks", want: "hooks", inside: true},
		"root itself":               {p: root + "/.git/.."},
	} {
		got, inside, err := insideRel(root, tt.p)
		if (err != nil) != tt.refused {
			t.Errorf("%s: err = %v, want refused=%v", name, err, tt.refused)
			continue
		}
		if got != tt.want || inside != tt.inside {
			t.Errorf("%s: insideRel(%q) = %q, %v; want %q, %v", name, tt.p, got, inside, tt.want, tt.inside)
		}
	}

	// A .git that is a file (a worktree) is no directory to step out of.
	wt := filepath.Join(base, "wt")
	write(t, filepath.Join(wt, ".git"), "gitdir: /elsewhere\n")
	if _, _, err := insideRel(wt, wt+"/.git/../x"); err == nil {
		t.Error("`..` after a .git file was not refused")
	}
}

// hooksPath and include values reach insideRel with their `..` intact.
func TestDotDotNotCleanedBeforeCheck(t *testing.T) {
	home := t.TempDir()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(root, ".git", "config"), "[core]\n\thooksPath = tools/../hooks\n")
	cfg, err := RepoConfig(root, Env{Home: home, ConfigHome: filepath.Join(home, ".config")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := HooksPathsInside(cfg, root, home); err == nil || !strings.Contains(err.Error(), "core.hooksPath") {
		t.Errorf("hooksPath tools/../hooks: err = %v, want refused", err)
	}

	write(t, filepath.Join(root, ".git", "config"), "[include]\n\tpath = ../conf/../x.inc\n[include]\n\tpath = ../ok.inc\n")
	cfg, err = RepoConfig(root, Env{Home: home, ConfigHome: filepath.Join(home, ".config")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := IncludesInside(cfg, root); err == nil || !strings.Contains(err.Error(), "include") {
		t.Errorf("include ../conf/../x.inc: err = %v, want refused", err)
	}
}
