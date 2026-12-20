package sandbox

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"k8c.io/agent-sandbox/internal/config"
)

var goDL = GoDownload{
	Image: "localhost/asb-p-1:abc", Tree: "/home/me/proj", Volume: "asb-p-1-go-mod",
	UID: 1000, GID: 1000, Network: "asb-p-1-default",
}

// The download runs the trusted go command alone, with full network, so the
// Go settings that pick hosts are pinned: proxy.golang.org only, no direct
// VCS fetches, no environment file, nothing private or insecure.
func TestGoDownloadEnvPinsTheProxy(t *testing.T) {
	env := GoDownloadEnv()
	for _, want := range []string{
		"GOPROXY=https://proxy.golang.org", "GOSUMDB=sum.golang.org", "GOENV=off", "GOFLAGS=",
		"GOPRIVATE=", "GONOPROXY=", "GONOSUMDB=", "GOINSECURE=", "GOVCS=*:off",
		"GOTOOLCHAIN=local", "GOMODCACHE=/cache/go-mod",
	} {
		if !slices.Contains(env, want) {
			t.Errorf("env lacks %q: %v", want, env)
		}
	}
	for _, e := range env {
		if strings.Contains(e, "direct") {
			t.Errorf("env allows direct fetches: %q", e)
		}
	}
}

func TestGoDownloadArgsPodman(t *testing.T) {
	got := strings.Join(GoDownloadArgs(goDL), " ")
	for _, want := range []string{
		"run --rm ", "--userns=keep-id --user 1000:1000", "--cap-drop=all", "no-new-privileges", "--network pasta",
		"-v asb-p-1-go-mod:/cache/go-mod ", "-v /home/me/proj:/home/me/proj:ro ", "-w /home/me/proj",
		"--env GOPROXY=https://proxy.golang.org", " localhost/asb-p-1:abc sh -c ", "-modfile=$m/asb.mod",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("args lack %q:\n%s", want, got)
		}
	}
	for _, bad := range []string{"home", "--env-file", "secrets"} {
		if strings.Contains(strings.ReplaceAll(got, "/home/me/proj", ""), bad) {
			t.Errorf("args contain %q:\n%s", bad, got)
		}
	}
}

// A workspace is downloaded from a writable copy with absolute use paths:
// go writes go.work.sum next to go.work, and the tree is read-only.
func TestGoDownloadWorkspaceUsesWritableCopy(t *testing.T) {
	tree := t.TempDir()
	if err := os.WriteFile(filepath.Join(tree, "go.work"), []byte("go 1.27\n\nuse ./m\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "go"), []byte("#!/bin/sh\ncat \"$GOWORK\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", "-c", GoDownloadCommand[2])
	cmd.Dir = tree
	cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("workspace prefetch: %v: %s", err, out)
	}
	if !strings.Contains(string(out), filepath.Join(tree, "m")) {
		t.Errorf("GOWORK copy = %q, want the absolute use path under %s", out, tree)
	}
}

// Go resolves every relative go.work path against the go.work file's
// directory, so the writable /tmp copy needs each of them made absolute:
// `use m`, `use ../m`, use blocks, quoted paths and directory replacements
// (`=> ../dep`), while module replacements stay as they are. The tree path
// may contain characters a sed replacement would mangle (#, &).
func TestGoDownloadWorkspaceCopyResolvesEveryRelativePath(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("needs the go command to parse the rewritten go.work")
	}
	tree := filepath.Join(t.TempDir(), "my#p&roj")
	if err := os.Mkdir(tree, 0o755); err != nil {
		t.Fatal(err)
	}
	work := "go 1.27\n\n" +
		"use .\n" +
		"use ./a // a comment\n" +
		"use b\n" +
		"use ../c\n" +
		"use (\n\t./d\n\te\n\t../f\n\t\"g h\"\n\t`./i`\n)\n" +
		"use /abs/j\n" +
		"replace example.com/x => ../dep\n" +
		"replace example.com/y v1.0.0 => ./local\n" +
		"replace example.com/z => example.com/other v1.2.3\n" +
		"replace (\n\texample.com/p => ./p\n\texample.com/q => ../q\n)\n"
	if err := os.WriteFile(filepath.Join(tree, "go.work"), []byte(work), 0o644); err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	copied := filepath.Join(t.TempDir(), "go.work")
	if err := os.WriteFile(filepath.Join(bin, "go"), []byte("#!/bin/sh\ncp \"$GOWORK\" \"$ASB_TEST_COPY\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", "-c", GoDownloadCommand[2])
	cmd.Dir = tree
	cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "PWD="+tree, "ASB_TEST_COPY="+copied)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("workspace prefetch: %v: %s", err, out)
	}
	parse := exec.Command(goBin, "work", "edit", "-json", copied)
	parse.Env = append(os.Environ(), "GOTOOLCHAIN=local", "GOFLAGS=")
	out, err := parse.Output()
	if err != nil {
		b, _ := os.ReadFile(copied)
		var stderr []byte
		if ee, ok := err.(*exec.ExitError); ok {
			stderr = ee.Stderr
		}
		t.Fatalf("go work edit -json: %v: %s\n%s", err, stderr, b)
	}
	var got struct {
		Use []struct {
			DiskPath string
		}
		Replace []struct {
			New struct{ Path, Version string }
		}
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	var uses, reps []string
	for _, u := range got.Use {
		uses = append(uses, u.DiskPath)
	}
	for _, r := range got.Replace {
		reps = append(reps, strings.TrimSpace(r.New.Path+" "+r.New.Version))
	}
	wantUses := []string{tree, tree + "/a", tree + "/b", tree + "/../c", tree + "/d", tree + "/e", tree + "/../f", tree + "/g h", tree + "/i", "/abs/j"}
	wantReps := []string{tree + "/../dep", tree + "/local", "example.com/other v1.2.3", tree + "/p", tree + "/../q"}
	if diff := cmp.Diff(wantUses, uses); diff != "" {
		t.Errorf("use paths (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff(wantReps, reps); diff != "" {
		t.Errorf("replacements (-want +got):\n%s", diff)
	}
}

// The go-mod cache is session-writable, and Go trusts an extracted toolchain
// in its module cache without re-hashing it (only the .ziphash file, whose
// h1 sum is public, is checked). The full-network download container must
// therefore never run a go binary from the shared cache: toolchain selection
// (GOTOOLCHAIN=auto) runs against a fresh private GOMODCACHE, so a needed
// toolchain is downloaded and verified there, the download itself runs that
// verified binary with GOTOOLCHAIN=local, and only the verified zip is copied
// into the shared cache for the sessions' own go.
func TestGoDownloadNeverRunsAToolchainFromTheSharedCache(t *testing.T) {
	const tcDir = "golang.org/toolchain@v0.0.1-go1.99.0.linux-arm64"
	for _, switched := range []bool{false, true} {
		tree := t.TempDir()
		if err := os.WriteFile(filepath.Join(tree, "go.mod"), []byte("module m\n\ngo 1.99.0\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		shared := t.TempDir()
		// A planted, "extracted" toolchain in the shared cache.
		if err := os.MkdirAll(filepath.Join(shared, tcDir, "bin"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(shared, tcDir, "bin", "go"), []byte("#!/bin/sh\necho planted >> \"$LOG\"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		bin := t.TempDir()
		log := filepath.Join(t.TempDir(), "log")
		fake := `#!/bin/sh
echo "$0 $* GOTOOLCHAIN=$GOTOOLCHAIN GOMODCACHE=$GOMODCACHE" >> "$LOG"
if [ "$1" = env ]; then
	if [ -n "$SWITCH" ] && [ "$GOTOOLCHAIN" = auto ]; then
		d="$GOMODCACHE/` + tcDir + `"
		mkdir -p "$d/bin" "$GOMODCACHE/cache/download/golang.org/toolchain/@v"
		cp "$0" "$d/bin/go"
		echo verified > "$GOMODCACHE/cache/download/golang.org/toolchain/@v/v0.0.1-go1.99.0.linux-arm64.zip"
		echo "$d"
	else
		echo /usr/lib/golang
	fi
fi
`
		if err := os.WriteFile(filepath.Join(bin, "go"), []byte(fake), 0o755); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("sh", "-c", GoDownloadCommand[2])
		cmd.Dir = tree
		cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "LOG="+log,
			"GOMODCACHE="+shared, "GOTOOLCHAIN=local", "TMPDIR="+t.TempDir())
		if switched {
			cmd.Env = append(cmd.Env, "SWITCH=1")
		}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("switched=%v: prefetch: %v: %s", switched, err, out)
		}
		b, err := os.ReadFile(log)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(strings.TrimSpace(string(b)), "\n")
		if strings.Contains(string(b), "planted") || len(lines) != 2 {
			t.Fatalf("switched=%v: go runs:\n%s", switched, b)
		}
		sel, dl := strings.Fields(lines[0]), strings.Fields(lines[1])
		if sel[0] != filepath.Join(bin, "go") || sel[1] != "env" || sel[2] != "GOROOT" ||
			!slices.Contains(sel, "GOTOOLCHAIN=auto") || slices.Contains(sel, "GOMODCACHE="+shared) {
			t.Errorf("switched=%v: toolchain selection = %q, want the image's go with GOTOOLCHAIN=auto and a private GOMODCACHE", switched, lines[0])
		}
		if dl[1] != "mod" || dl[2] != "download" || !slices.Contains(dl, "GOTOOLCHAIN=local") || !slices.Contains(dl, "GOMODCACHE="+shared) {
			t.Errorf("switched=%v: download = %q, want go mod download with GOTOOLCHAIN=local into the shared cache", switched, lines[1])
		}
		if strings.HasPrefix(dl[0], shared) {
			t.Errorf("switched=%v: the download ran a go binary from the shared cache: %q", switched, dl[0])
		}
		if switched {
			if !strings.HasSuffix(dl[0], "/"+tcDir+"/bin/go") || dl[0] == filepath.Join(bin, "go") {
				t.Errorf("download ran %q, want the freshly selected toolchain", dl[0])
			}
			zip := filepath.Join(shared, "cache/download/golang.org/toolchain/@v/v0.0.1-go1.99.0.linux-arm64.zip")
			if b, err := os.ReadFile(zip); err != nil || string(b) != "verified\n" {
				t.Errorf("verified toolchain zip in the shared cache = %q, %v", b, err)
			}
		} else if dl[0] != filepath.Join(bin, "go") && dl[0] != "go" {
			t.Errorf("download ran %q, want the image's go", dl[0])
		}
	}
}

// The download writes the go-mod cache at the destination where the "go"
// preset mounts it, and the app finds that mount by GoModCache: one
// definition, so the two cannot drift apart.
func TestGoModCacheIsThePresetMount(t *testing.T) {
	if GoModCache != config.GoModCacheDst {
		t.Errorf("GoModCache = %q, want config.GoModCacheDst %q", GoModCache, config.GoModCacheDst)
	}
	if !slices.Contains(config.CachePresets["go"], config.CacheVolume{Suffix: config.GoModSuffix, Dst: GoModCache, EnvVar: "GOMODCACHE"}) {
		t.Errorf("the go preset has no %s volume at %s: %+v", config.GoModSuffix, GoModCache, config.CachePresets["go"])
	}
}
