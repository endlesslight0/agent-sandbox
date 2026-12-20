package applecontainer_test

import (
	"slices"
	"strings"
	"testing"

	"k8c.io/agent-sandbox/internal/applecontainer"
	"k8c.io/agent-sandbox/internal/config"
	"k8c.io/agent-sandbox/internal/initd"
	"k8c.io/agent-sandbox/internal/project"
	"k8c.io/agent-sandbox/internal/sandbox"
)

var macUser = initd.SessionUser{Name: "u", GID: 20, Home: "/Users/u"}

// _init's flags from a PID 1 argv, after the "_init" subcommand.
func initFlags(t *testing.T, cmd []string) []string {
	t.Helper()
	i := slices.Index(cmd, "_init")
	if i < 0 {
		t.Fatalf("no _init in %q", cmd)
	}
	return cmd[i+1:]
}

// InitCommand passes a real session user to _init as --user-name, --gid and
// --home, and _init's own parser reads back the same user; an empty user
// emits none of the flags.
func TestInitCommandPassesSessionUser(t *testing.T) {
	cfg := config.Defaults()
	cmd := applecontainer.InitCommand(cfg, 502, nil, "asb-proj", "192.168.65.1", applecontainer.GuestBinds{}, macUser)
	flags := initFlags(t, cmd)
	for _, want := range []string{"--user-name=u", "--gid=20", "--home=/Users/u", "--uid=502"} {
		if !slices.Contains(flags, want) {
			t.Errorf("init command lacks %q: %q", want, flags)
		}
	}
	o, err := initd.ParseArgs(flags)
	if err != nil {
		t.Fatalf("_init cannot parse its argv: %v", err)
	}
	if o.User != macUser {
		t.Errorf("parsed user = %+v, want %+v", o.User, macUser)
	}
	if err := o.User.Validate(); err != nil {
		t.Errorf("parsed user invalid: %v", err)
	}

	none := applecontainer.InitCommand(cfg, 502, nil, "asb-proj", "192.168.65.1", applecontainer.GuestBinds{}, initd.SessionUser{})
	for _, f := range none {
		for _, p := range []string{"--user-name", "--gid", "--home"} {
			if strings.HasPrefix(f, p+"=") {
				t.Errorf("empty session user emitted %q", f)
			}
		}
	}
}

// Lowering with a real session user carries the flags into the run argv's
// PID 1 command, and they are part of the hashed argv: a different user is a
// different config hash.
func TestLowerCarriesSessionUserIntoPID1(t *testing.T) {
	cfg := config.Defaults()
	lowerWith := func(u initd.SessionUser) applecontainer.RunArgs {
		t.Helper()
		p, in := lowerFixture(t, []string{".git", ".agent-sandbox"}, cfg)
		in.CommandWithBinds = func(b applecontainer.GuestBinds) []string {
			return applecontainer.InitCommand(cfg, 502, nil, project.Hostname(p.Root), "192.168.65.1", b, u)
		}
		args, _, err := applecontainer.Lower(in)
		if err != nil {
			t.Fatal(err)
		}
		return args
	}
	with, without := lowerWith(macUser), lowerWith(initd.SessionUser{})
	flags := initFlags(t, with.Args)
	for _, want := range []string{"--user-name=u", "--gid=20", "--home=/Users/u"} {
		if !slices.Contains(flags, want) {
			t.Errorf("lowered PID 1 lacks %q: %q", want, flags)
		}
	}
	if with.Hash == without.Hash {
		t.Errorf("config hash %q ignores the session user", with.Hash)
	}
}

// The go-mod download container (Apple form): --uid/--gid on
// `container run` (verified against container CLI 1.8.0: id -u/-g report
// them), all capabilities dropped, the sandbox's own network, the tree
// read-only at its host path, the pinned Go env, and nothing that carries
// secrets or a podman-only flag.
func TestGoDownloadArgsApple(t *testing.T) {
	in := sandbox.GoDownload{
		Image: "localhost/asb-p-1:abc", Tree: "/Users/u/src/proj", Volume: "/Users/u/.local/share/agent-sandbox/volumes/p-1/go-mod",
		UID: 502, GID: 20, Network: "asb-p-1-default",
		Labels: map[string]string{"test.key": "v"},
	}
	args, err := applecontainer.GoDownloadArgs(in)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(args, " ")
	for _, want := range []string{
		"run --rm ", " --uid 502 --gid 20 ", " --cap-drop ALL ", " --network asb-p-1-default ",
		" --label test.key=v ",
		" --mount type=bind,source=/Users/u/.local/share/agent-sandbox/volumes/p-1/go-mod,target=" + sandbox.GoModCache + " ",
		" --mount type=bind,source=/Users/u/src/proj,target=/Users/u/src/proj,readonly ",
		" --workdir /Users/u/src/proj ",
		" --env GOPROXY=https://proxy.golang.org ",
		" localhost/asb-p-1:abc ",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("args lack %q:\n%s", want, got)
		}
	}
	if !slices.Equal(args[len(args)-len(sandbox.GoDownloadCommand):], sandbox.GoDownloadCommand) {
		t.Errorf("args do not end with the download command:\n%s", got)
	}
	for _, e := range sandbox.GoDownloadEnv() {
		if !strings.Contains(got, " --env "+e+" ") {
			t.Errorf("args lack --env %s", e)
		}
	}
	for _, bad := range []string{"--env-file", "secrets", "--userns", "--security-opt", "--user ", "--privileged", "--cap-add", "-v "} {
		if strings.Contains(got, bad) {
			t.Errorf("args contain %q:\n%s", bad, got)
		}
	}

	// A named (non-host-directory) volume is attached with -v.
	in.Volume = "asb-p-1-go-mod"
	args, err = applecontainer.GoDownloadArgs(in)
	if got := strings.Join(args, " "); err != nil || !strings.Contains(got, " -v asb-p-1-go-mod:"+sandbox.GoModCache+" ") {
		t.Errorf("named volume not attached with -v (err %v):\n%s", err, got)
	}
}

// Like every other Apple --mount, the download container's mount paths are
// checked (fail closed): a ',' or '=' would add --mount fields.
func TestGoDownloadArgsAppleRefusesUnexpressibleMountPaths(t *testing.T) {
	ok := sandbox.GoDownload{Image: "img", Tree: "/Users/u/src/proj", Volume: "/Users/u/data/go-mod", Network: "n"}
	for name, mutate := range map[string]func(*sandbox.GoDownload){
		"volume with comma":  func(in *sandbox.GoDownload) { in.Volume = "/Users/u/da,ta/go-mod" },
		"volume with equals": func(in *sandbox.GoDownload) { in.Volume = "/Users/u/data=x/go-mod" },
		"tree with comma":    func(in *sandbox.GoDownload) { in.Tree = "/Users/u/src/p,target=/etc" },
		// -v NAME:TARGET splits at ':'; CopyVolumeArgs refuses it too.
		"named volume with colon": func(in *sandbox.GoDownload) { in.Volume = "asb-x:/etc" },
		"empty volume":            func(in *sandbox.GoDownload) { in.Volume = "" },
	} {
		in := ok
		mutate(&in)
		if args, err := applecontainer.GoDownloadArgs(in); err == nil {
			t.Errorf("%s: accepted: %q", name, args)
		}
	}
}
