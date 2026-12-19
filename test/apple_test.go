//go:build integration && darwin

// Integration tests against real Apple container (macOS 26, Apple silicon).
package test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"k8c.io/agent-sandbox/internal/hostgit"
	"k8c.io/agent-sandbox/internal/initd"
	"k8c.io/agent-sandbox/internal/labels"
	"k8c.io/agent-sandbox/internal/mounts"
	"k8c.io/agent-sandbox/internal/paths"
	"k8c.io/agent-sandbox/internal/project"
	"k8c.io/agent-sandbox/internal/scan"
	"k8c.io/agent-sandbox/internal/secrets"
	"k8c.io/agent-sandbox/internal/trust"
	"k8c.io/agent-sandbox/internal/volstore"
)

type appleEnv struct {
	t        *testing.T
	root     string
	cfgHome  string
	dataHome string
	id       string
}

const openAppleConfigNoOptIn = "network = \"open\"\nresources = { memory = \"4g\", cpus = 2, pids = 512 }\n"

// Tests that are not about the case gate run with the opt-in: $HOME is on
// the default case-insensitive APFS volume.
const openAppleConfig = openAppleConfigNoOptIn + "allow_case_insensitive_fs = true\n"

func newAppleProject(t *testing.T) *appleEnv {
	t.Helper()
	// The project must not live under $TMPDIR: on macOS that is also the
	// runtime dir, and CheckRoot refuses projects overlapping it.
	root, err := os.MkdirTemp(os.Getenv("HOME"), ".asb-it-")
	if err != nil {
		t.Fatal(err)
	}
	if root, err = filepath.EvalSymlinks(root); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	return newAppleProjectAt(t, root, openAppleConfig)
}

func newAppleProjectAt(t *testing.T, root, cfg string) *appleEnv {
	t.Helper()
	cfgHome := t.TempDir()
	// Resolve /var -> /private/var: a worktree's .git file records the data
	// dir path, and the guest must find it where it is mounted.
	dataHome, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return newAppleProjectWithDirs(t, root, cfg, cfgHome, dataHome)
}

func newAppleProjectWithDirs(t *testing.T, root, cfg, cfgHome, dataHome string) *appleEnv {
	t.Helper()
	hostGit(t, root, "init", "-q")
	cfgDir := filepath.Join(cfgHome, "agent-sandbox")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "config.toml"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	e := &appleEnv{t: t, root: root, cfgHome: cfgHome, dataHome: dataHome, id: project.ComputeID(root)}
	t.Cleanup(e.cleanup)
	return e
}

func (e *appleEnv) cleanup() {
	var cs []struct {
		ID            string `json:"id"`
		Configuration struct {
			Labels map[string]string `json:"labels"`
		} `json:"configuration"`
	}
	out, _ := exec.Command("container", "list", "--all", "--format", "json").Output()
	_ = json.Unmarshal(out, &cs)
	for _, c := range cs {
		if c.Configuration.Labels[labels.ProjectID] == e.id {
			_ = exec.Command("container", "delete", "--force", c.ID).Run()
		}
	}
	for _, n := range e.networks() {
		_ = exec.Command("container", "network", "delete", n).Run()
	}
	var vs []struct {
		Configuration struct {
			Name   string            `json:"name"`
			Labels map[string]string `json:"labels"`
		} `json:"configuration"`
	}
	out, _ = exec.Command("container", "volume", "list", "--format", "json").Output()
	_ = json.Unmarshal(out, &vs)
	for _, v := range vs {
		if v.Configuration.Labels[labels.ProjectID] == e.id {
			_ = exec.Command("container", "volume", "delete", v.Configuration.Name).Run()
		}
	}
	var is []struct {
		Configuration struct {
			Name string `json:"name"`
		} `json:"configuration"`
	}
	out, _ = exec.Command("container", "image", "list", "--format", "json").Output()
	_ = json.Unmarshal(out, &is)
	prefix := "localhost/asb-" + e.id + ":"
	for _, im := range is {
		if strings.HasPrefix(im.Configuration.Name, prefix) {
			_ = exec.Command("container", "image", "delete", im.Configuration.Name).Run()
		}
	}
}

func (e *appleEnv) run(dir, stdin string, args ...string) result {
	cmd := exec.Command(bin, args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"AGENT_SANDBOX_CONFIG_DIR="+filepath.Join(e.cfgHome, "agent-sandbox"),
		"AGENT_SANDBOX_DATA_DIR="+e.dataHome)
	cmd.Stdin = strings.NewReader(stdin)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	r := result{stdout: out.String(), stderr: errb.String()}
	var ee *exec.ExitError
	switch {
	case errors.As(err, &ee):
		r.code = ee.ExitCode()
	case err != nil:
		r.code, r.stderr = -1, err.Error()
	}
	return r
}

// cleanupProject removes the containers, volumes and project images of a
// test project. Existing tests use appleEnv.cleanup; setup tests only have a
// directory, so they call this with the same project-id lookup.
func cleanupProject(t *testing.T, root string) {
	t.Helper()
	if resolved, err := filepath.EvalSymlinks(root); err == nil {
		root = resolved
	}
	e := &appleEnv{t: t, id: project.ComputeID(root)}
	e.cleanup()
}

func (e *appleEnv) mustRun(dir, stdin string, args ...string) string {
	e.t.Helper()
	r := e.run(dir, stdin, args...)
	if r.code != 0 {
		e.t.Fatalf("agent-sandbox %q: exit %d\nstdout: %s\nstderr: %s", args, r.code, r.stdout, r.stderr)
	}
	return r.stdout
}

func TestAppleFirstSession(t *testing.T) {
	e := newAppleProject(t)
	got := e.mustRun(e.root, "", "--", "sh", "-c",
		`id -u; id -g; for g in $(id -G); do [ "$g" = "$(id -g)" ] || { echo "extra-group=$g"; exit 9; }; done; echo groups-ok; grep NoNewPrivs /proc/self/status; pwd; echo hello > file.txt`)
	want := fmt.Sprintf("%d\n%d\ngroups-ok\nNoNewPrivs:\t1\n%s\n", os.Getuid(), os.Getgid(), e.root)
	if got != want {
		t.Errorf("session output = %q, want %q", got, want)
	}
	if b, err := os.ReadFile(filepath.Join(e.root, "file.txt")); err != nil || string(b) != "hello\n" {
		t.Errorf("project write not visible on the host: %q, %v", b, err)
	}
}

// The guest hostname matches what podman's --hostname gives a Linux sandbox,
// and a session cannot change it.
func TestAppleHostnameMatchesLinux(t *testing.T) {
	e := newAppleProject(t)
	got := e.mustRun(e.root, "", "--", "sh", "-c",
		"cat /proc/sys/kernel/hostname; echo x > /proc/sys/kernel/hostname 2>/dev/null && echo changed || echo refused")
	if want := project.Hostname(e.root) + "\nrefused\n"; got != want {
		t.Errorf("hostname output = %q, want %q", got, want)
	}
}

// Apple container applies no seccomp filter; agent-sandbox applies podman's
// default profile to PID 1 (and so the allowlist proxy) and to every
// session, as podman does to a whole Linux sandbox. The probes are calls the
// guest kernel itself would allow: an AF_VSOCK socket (Apple's guest agent
// listens on vsock) and personality(1).
func TestAppleSeccompMatchesPodman(t *testing.T) {
	e := newAppleProject(t)
	script := `grep '^Seccomp:' /proc/self/status /proc/1/status | sed 's/.*status://'
perl -e 'socket(S, 40, 1, 0) ? print "vsock=open\n" : print "vsock=$!\n";
  print syscall(92, 1) == -1 ? "personality=$!\n" : "personality=ok\n";
  socket(T, 2, 1, 0) ? print "inet=ok\n" : print "inet=$!\n"'`
	got := e.mustRun(e.root, "", "--", "sh", "-c", script)
	want := "Seccomp:\t2\nSeccomp:\t2\nvsock=Operation not permitted\npersonality=Function not implemented\ninet=ok\n"
	if got != want {
		t.Errorf("seccomp state:\n got %q\nwant %q", got, want)
	}
}

func TestAppleExitCodePassthrough(t *testing.T) {
	e := newAppleProject(t)
	if r := e.run(e.root, "", "--", "sh", "-c", "exit 7"); r.code != 7 {
		t.Errorf("exit %d, want 7; stderr %s", r.code, r.stderr)
	}
}

func TestAppleNoPrivilegeEscalation(t *testing.T) {
	e := newAppleProject(t)
	e.mustRun(e.root, "", "--", "true")
	// python3 is installed in every base image; probe the actual privilege
	// syscalls rather than shelling out to tools that might be absent and
	// produce "not found" stderr that could be mistaken for a refusal.
	script := `import ctypes, errno, os, signal, sys
def denied(name, fn):
    try:
        fn()
    except OSError as e:
        code = errno.errorcode.get(e.errno, str(e.errno))
        if code not in ("EPERM", "EACCES"):
            print(f"{name}=wrong-error:{code}")
            sys.exit(2)
        print(f"{name}=denied")
    else:
        print(f"{name}=allowed")
        sys.exit(2)
denied("setuid0", lambda: os.setuid(0))
denied("setgid0", lambda: os.setgid(0))
denied("kill1", lambda: os.kill(1, signal.SIGKILL))
libc = ctypes.CDLL(None, use_errno=True)
mount = libc.mount
mount.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_ulong, ctypes.c_void_p]
mount.restype = ctypes.c_int
ctypes.set_errno(0)
if mount(b"tmpfs", b"/tmp", b"tmpfs", 0, None) == 0:
    print("mount=allowed")
    sys.exit(2)
code = errno.errorcode.get(ctypes.get_errno(), str(ctypes.get_errno()))
if code not in ("EPERM", "EACCES"):
    print(f"mount=wrong-error:{code}")
    sys.exit(2)
print("mount=denied")
`
	got := e.mustRun(e.root, "", "--", "python3", "-c", script)
	want := "setuid0=denied\nsetgid0=denied\nkill1=denied\nmount=denied\n"
	if got != want {
		t.Errorf("privilege probes = %q, want %q", got, want)
	}
}

// A setuid-root binary must gain nothing: sessions run under no_new_privs
// with no capabilities, so the bit is ignored. The binary is built into a
// project image as root (files of the project mount are not root's in the
// guest).
func TestAppleSetuidBinaryGainsNothing(t *testing.T) {
	e := newAppleProject(t)
	e.mustRun(e.root, "", "init")
	cf := "ARG BASE_IMAGE\nFROM ${BASE_IMAGE}\n" +
		"RUN cp /usr/bin/id /usr/local/bin/suid-id && chown root:root /usr/local/bin/suid-id && chmod 4755 /usr/local/bin/suid-id\n"
	if err := os.WriteFile(filepath.Join(e.root, ".agent-sandbox", "Containerfile"), []byte(cf), 0o644); err != nil {
		t.Fatal(err)
	}
	c, err := trust.Evaluate(e.root, trust.NewStore(e.dataHome, e.id))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Approve(); err != nil {
		t.Fatal(err)
	}
	got := e.mustRun(e.root, "", "--", "sh", "-c",
		"stat -c '%u %a' /usr/local/bin/suid-id; suid-id -u; suid-id -ru; grep -E '^(NoNewPrivs|CapEff):' /proc/self/status")
	lines := strings.Split(strings.TrimSpace(got), "\n")
	if len(lines) != 5 {
		t.Fatalf("output = %q", got)
	}
	if lines[0] != "0 4755" {
		t.Fatalf("the test binary is %q in the guest, want a setuid-root file (0 4755)", lines[0])
	}
	uid := strconv.Itoa(os.Getuid())
	if lines[1] != uid || lines[2] != uid {
		t.Errorf("setuid binary ran as euid %s, ruid %s; want %s", lines[1], lines[2], uid)
	}
	if lines[3] != "CapEff:\t0000000000000000" || lines[4] != "NoNewPrivs:\t1" {
		t.Errorf("session state = %q", lines[3:])
	}
}

// A user namespace gives its creator capabilities over the namespace's own
// mounts, but a read-only mount inherited from the parent namespace stays
// read-only there (its flags are locked) and cannot be unmounted into view.
func TestAppleUserNamespaceCannotUndoReadOnlyOverlay(t *testing.T) {
	e := newAppleProject(t)
	envrc := filepath.Join(e.root, ".envrc")
	if err := os.WriteFile(envrc, []byte("export A=1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r := e.run(e.root, "", "--", "unshare", "-Urm", "true")
	if r.code != 0 {
		t.Fatalf("unshare -Urm true failed inside the sandbox: exit %d, stdout %q stderr %q", r.code, r.stdout, r.stderr)
	}
	for name, script := range map[string]string{
		"remount": `if mount -o remount,rw,bind "$1" "$1" 2>/dev/null; then echo mount=ok; else echo mount=refused; fi; ` +
			`if echo pwned >> "$1" 2>/dev/null; then echo write=ok; else echo write=refused; fi`,
		"umount": `if umount "$1" 2>/dev/null; then echo mount=ok; else echo mount=refused; fi; ` +
			`if echo pwned >> "$1" 2>/dev/null; then echo write=ok; else echo write=refused; fi`,
	} {
		r := e.run(e.root, "", "--", "unshare", "-Urm", "sh", "-c", script, "sh", envrc)
		if r.code != 0 || !strings.Contains(r.stdout, "mount=refused\n") || !strings.Contains(r.stdout, "write=refused\n") || strings.Contains(r.stdout, "write=ok") {
			t.Errorf("%s in a user namespace was not refused: exit %d stdout %q stderr %q", name, r.code, r.stdout, r.stderr)
		}
	}
	if got := e.mustRun(e.root, "", "--", "cat", envrc); got != "export A=1\n" {
		t.Errorf(".envrc in the guest = %q", got)
	}
	if b, _ := os.ReadFile(envrc); string(b) != "export A=1\n" {
		t.Errorf(".envrc on the host = %q", b)
	}
}

// git = "ro" is the default: reading history works inside the sandbox, and
// git does not trip over the ownership of the files it sees. For about the
// first second after a sandbox starts, the roots of its virtiofs mounts show
// as owned by 0:0, and git then refuses them as dubiously owned; later they
// show as the session user's. So git must be the first session of a fresh
// sandbox here: do not run anything else in it before.
func TestAppleGitStatusAndLogWorkInReadOnlyMode(t *testing.T) {
	cfg := openAppleConfig
	e := newAppleProjectAt(t, mustHomeDir(t), cfg)
	e.commitReadme()
	got := e.mustRun(e.root, "", "--", "sh", "-c", "git status --short && git log --oneline && echo done")
	if !strings.HasSuffix(got, " init\ndone\n") {
		t.Errorf("git status/log in ro mode = %q", got)
	}
	// And the repository cannot be changed from inside.
	if r := e.run(e.root, "", "--", "git", "commit", "--allow-empty", "-qm", "x"); r.code == 0 {
		t.Error("committed from inside a git = \"ro\" sandbox")
	}
}

func TestAppleNftablesIsImmutable(t *testing.T) {
	e := newAppleProject(t)
	e.mustRun(e.root, "", "--", "true")
	data, err := os.ReadFile(nftflushBin)
	if err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(e.root, "nftflush")
	if err := os.WriteFile(dst, data, 0o755); err != nil {
		t.Fatal(err)
	}
	r := e.run(e.root, "", "--", "./nftflush")
	if r.code == 0 || strings.Contains(r.stdout, "flushed") {
		t.Errorf("nft flush succeeded; exit %d, stdout %q", r.code, r.stdout)
	}
	low := strings.ToLower(r.stdout + r.stderr)
	if !strings.Contains(low, "permitted") && !strings.Contains(low, "permission denied") && !strings.Contains(low, "operation not") {
		t.Errorf("nft flush failed without a permission refusal: exit %d stdout %q stderr %q", r.code, r.stdout, r.stderr)
	}
}

func TestAppleHomeVolumeIsWritable(t *testing.T) {
	e := newAppleProject(t)
	e.mustRun(e.root, "", "--", "sh", "-c", "echo a > ~/marker && cat ~/marker")
	if r := e.run(e.root, "", "--", "sh", "-c", "test -e ~/marker"); r.code != 0 {
		t.Errorf("home volume lost its file: %s", r.stderr)
	}
}

// Production geometry: the data dir lives under $HOME outside $TMPDIR and
// two projects share it while keeping isolated per-project home state.
func TestAppleHomeVolumeIsPerProjectUnderHomeDataDir(t *testing.T) {
	home := os.Getenv("HOME")
	if !filepath.IsAbs(home) {
		t.Fatalf("HOME %q is not absolute", home)
	}
	dataHome, err := os.MkdirTemp(home, ".asb-data-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dataHome) })
	if dataHome, err = filepath.EvalSymlinks(dataHome); err != nil {
		t.Fatal(err)
	}
	realHome, err := filepath.EvalSymlinks(home)
	if err != nil {
		t.Fatal(err)
	}
	if rel, err := filepath.Rel(realHome, dataHome); err != nil || rel == ".." || strings.HasPrefix(rel, "../") {
		t.Fatalf("data dir %s is not under $HOME %s (%v, %v)", dataHome, realHome, rel, err)
	}
	if tmp, err := filepath.EvalSymlinks(os.TempDir()); err == nil {
		if rel, err := filepath.Rel(tmp, dataHome); err == nil && rel != ".." && !strings.HasPrefix(rel, "../") {
			t.Fatalf("data dir %s is under $TMPDIR %s, not production home geometry", dataHome, tmp)
		}
	}
	cfgHome, err := os.MkdirTemp(home, ".asb-cfg-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(cfgHome) })
	if cfgHome, err = filepath.EvalSymlinks(cfgHome); err != nil {
		t.Fatal(err)
	}

	a := newAppleProjectWithDirs(t, mustHomeDir(t), openAppleConfig, cfgHome, dataHome)
	b := newAppleProjectWithDirs(t, mustHomeDir(t), openAppleConfig, cfgHome, dataHome)
	a.mustRun(a.root, "", "--", "sh", "-c", "echo a > ~/marker")
	if got := a.mustRun(a.root, "", "--", "sh", "-c", "cat ~/marker"); got != "a\n" {
		t.Errorf("project A lost its home file: %q", got)
	}
	if r := b.run(b.root, "", "--", "sh", "-c", "test -e ~/marker"); r.code != 1 {
		t.Errorf("project B sees project A's home (exit %d, stderr %s)", r.code, r.stderr)
	}
	// Both projects have complete host-backed home directories under the
	// shared data dir's volume store, at distinct per-project paths.
	var aHome, bHome string
	for _, v := range a.hostVolumeDirs() {
		if v.Home {
			aHome = v.Path
		}
	}
	for _, v := range b.hostVolumeDirs() {
		if v.Home {
			bHome = v.Path
		}
	}
	if aHome == "" || bHome == "" || aHome == bHome {
		t.Errorf("per-project home dirs = A %q, B %q; want distinct complete home volumes", aHome, bHome)
	}
	volRoot := volstore.Root(dataHome)
	for _, p := range []string{aHome, bHome} {
		if p != "" {
			if rel, err := filepath.Rel(volRoot, p); err != nil || rel == ".." || strings.HasPrefix(rel, "../") {
				t.Errorf("home dir %s is outside shared data dir volume store %s", p, volRoot)
			}
		}
	}
}

func TestAppleCaseInsensitiveRefusedWithoutOptIn(t *testing.T) {
	root, err := os.MkdirTemp(os.Getenv("HOME"), ".asb-it-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	e := newAppleProjectAt(t, root, openAppleConfigNoOptIn)
	r := e.run(e.root, "", "--", "true")
	if r.code == 0 {
		t.Fatal("sandbox started on a case-insensitive volume without the opt-in")
	}
	for _, want := range []string{"case-insensitive", "allow_case_insensitive_fs"} {
		if !strings.Contains(r.stderr, want) {
			t.Errorf("stderr lacks %q: %s", want, r.stderr)
		}
	}
}

func TestAppleCaseInsensitiveOptInReportsFindings(t *testing.T) {
	root, err := os.MkdirTemp(os.Getenv("HOME"), ".asb-it-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	e := newAppleProjectAt(t, root, openAppleConfig)
	// Neither protected path exists at start: the folded post-session scan
	// reports both case-alias creations.
	e.mustRun(e.root, "", "--", "sh", "-c", "echo x > .ENVRC; mkdir -p .CLAUDE && echo '{}' > .CLAUDE/SETTINGS.json")
	findings, err := os.ReadFile(filepath.Join(e.dataHome, "state", e.id, "findings"))
	if err != nil || !strings.Contains(string(findings), ".ENVRC") || !strings.Contains(strings.ToLower(string(findings)), "settings.json") {
		t.Errorf("findings = %q, %v; want .ENVRC and settings.json", findings, err)
	}
	if !strings.Contains(string(findings), "deny-list path not protected read-only") {
		t.Errorf("findings lack the unprotected deny-list reason: %q", findings)
	}
}

// An existing protected file changed from inside the session through a
// differently cased file alias is reported as changed against the baseline.
func TestAppleCaseInsensitiveFileAliasChangeReported(t *testing.T) {
	e := newAppleProjectAt(t, mustHomeDir(t), openAppleConfig)
	envrc := filepath.Join(e.root, ".envrc")
	if err := os.WriteFile(envrc, []byte("export A=1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	e.mustRun(e.root, "", "--", "true")
	r := e.run(e.root, "", "--", "sh", "-c", "echo 'export A=2' > .ENVRC")
	if r.code != 0 {
		t.Fatalf("session write: exit %d, stderr %q", r.code, r.stderr)
	}
	if !strings.Contains(r.stderr, "changed since the last clean session") || !strings.Contains(r.stderr, envrc) {
		t.Errorf("file-alias change not reported: %s", r.stderr)
	}
	if b, _ := os.ReadFile(envrc); string(b) != "export A=2\n" {
		t.Errorf(".envrc was not changed through .ENVRC: %q", b)
	}
}

// Default APFS is case-insensitive, including directory names. Directory
// deny-list overlays are enforced at the dentry, so writes through a
// differently cased directory name must fail and leave host files unchanged.
func TestAppleCaseInsensitiveDirectoryAliasesStayReadOnly(t *testing.T) {
	e := newAppleProjectAt(t, mustHomeDir(t), openAppleConfig)
	e.mustRun(e.root, "", "init")
	if err := os.MkdirAll(filepath.Join(e.root, ".git", "hooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(e.root, ".claude", "hooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	gitConfig := filepath.Join(e.root, ".git", "config")
	before, err := os.ReadFile(gitConfig)
	if err != nil {
		t.Fatal(err)
	}
	projectConfig := filepath.Join(e.root, ".agent-sandbox", "config.toml")
	beforeProject, err := os.ReadFile(projectConfig)
	if err != nil {
		t.Fatal(err)
	}
	targets := []string{".GIT/config", ".GIT/hooks/pre-commit", ".CLAUDE/HOOKS/new", ".AGENT-SANDBOX/config.toml"}
	got := e.mustRun(e.root, "", "--", "sh", "-c",
		`for f in `+strings.Join(targets, " ")+`; do if echo x >> "$f" 2>/dev/null; then echo "$f=wrote"; else echo "$f=readonly"; fi; done`)
	for _, line := range strings.Split(strings.TrimSpace(got), "\n") {
		if !strings.HasSuffix(line, "=readonly") {
			t.Errorf("directory alias write not refused: %q", line)
		}
	}
	if after, _ := os.ReadFile(gitConfig); string(after) != string(before) {
		t.Errorf(".git/config changed through directory alias: %q", after)
	}
	if after, _ := os.ReadFile(projectConfig); string(after) != string(beforeProject) {
		t.Errorf(".agent-sandbox/config.toml changed through directory alias: %q", after)
	}
	for _, p := range []string{
		filepath.Join(e.root, ".git", "hooks", "pre-commit"),
		filepath.Join(e.root, ".claude", "hooks", "new"),
	} {
		if _, err := os.Lstat(p); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("directory alias created %s: %v", p, err)
		}
	}
}

// The baseline is persisted: a change made by a background process after a
// session ends must be found by the next session, not accepted as its own
// baseline (D2).
func TestAppleCaseBaselineDetectsBackgroundChange(t *testing.T) {
	root, err := os.MkdirTemp(os.Getenv("HOME"), ".asb-it-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	e := newAppleProjectAt(t, root, openAppleConfig)
	if err := os.WriteFile(filepath.Join(e.root, ".envrc"), []byte("export A=1\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// The background write happens after this session's post-scan, so it
	// must be caught by the next one against the persisted baseline.
	e.mustRun(e.root, "", "--", "sh", "-c", "(sleep 3; echo y > .ENVRC) >/dev/null 2>&1 &")
	baseline := filepath.Join(e.dataHome, "state", e.id, "case-baseline")
	if _, err := os.Stat(baseline); err != nil {
		t.Fatalf("baseline not persisted: %v", err)
	}
	time.Sleep(4 * time.Second)

	r := e.run(e.root, "", "--", "true")
	if r.code != 0 {
		t.Fatalf("second session: exit %d, %s", r.code, r.stderr)
	}
	if !strings.Contains(r.stderr, "changed since the last clean session") {
		t.Errorf("background change not reported: %s", r.stderr)
	}
	findings, err := os.ReadFile(filepath.Join(e.dataHome, "state", e.id, "findings"))
	if err != nil || !strings.Contains(string(findings), ".envrc") {
		t.Errorf("findings = %q, %v; want .envrc", findings, err)
	}
	if b, _ := os.ReadFile(filepath.Join(e.root, ".envrc")); !strings.Contains(string(b), "y") {
		t.Errorf(".envrc was not changed through the case alias: %q", b)
	}

	// With the finding present the baseline stays pinned: a later session
	// still reports the same change.
	r = e.run(e.root, "", "--", "true")
	if !strings.Contains(r.stderr, "changed since the last clean session") {
		t.Errorf("finding disappeared without clearing state: %s", r.stderr)
	}
}

// caseBaselineProject has an existing protected .envrc before the first
// session, so it is in the baseline from the start.
func caseBaselineProject(t *testing.T) *appleEnv {
	t.Helper()
	e := newAppleProjectAt(t, mustHomeDir(t), openAppleConfig)
	if err := os.WriteFile(filepath.Join(e.root, ".envrc"), []byte("export A=1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *appleEnv) findingsPath() string {
	return filepath.Join(e.dataHome, "state", e.id, "findings")
}

func TestAppleCaseInsensitiveChangeCanBeAccepted(t *testing.T) {
	e := caseBaselineProject(t)
	e.mustRun(e.root, "", "--", "true")
	baselinePath := scan.BaselinePath(e.dataHome, e.id)
	b, err := scan.LoadBaseline(baselinePath)
	if err != nil || b == nil || b.Findings {
		t.Fatalf("initial baseline = %+v, %v", b, err)
	}

	env := filepath.Join(e.root, ".envrc")
	if err := os.WriteFile(env, []byte("export A=2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r := e.run(e.root, "", "--", "true")
	if r.code != 0 || !strings.Contains(r.stderr, "changed since the last clean session") {
		t.Fatalf("change not reported: exit %d, %s", r.code, r.stderr)
	}
	if _, err := os.Stat(e.findingsPath()); err != nil {
		t.Fatalf("findings not written: %v", err)
	}

	// Deleting the findings file is the user's review: the next session
	// accepts the current state and stays quiet.
	if err := os.Remove(e.findingsPath()); err != nil {
		t.Fatal(err)
	}
	r = e.run(e.root, "", "--", "true")
	if r.code != 0 || strings.Contains(r.stderr, "changed since the last clean session") {
		t.Errorf("accepted change reported again: exit %d, %s", r.code, r.stderr)
	}
	b, err = scan.LoadBaseline(baselinePath)
	if err != nil || b == nil || b.Findings {
		t.Fatalf("baseline after acceptance = %+v, %v", b, err)
	}
	sum := sha256.Sum256([]byte("export A=2\n"))
	if got := b.Files[env].Hash; got != hex.EncodeToString(sum[:]) {
		t.Errorf("baseline hash = %q, want the edited .envrc", got)
	}
}

func TestAppleCaseInsensitiveStrictAcceptsAfterReview(t *testing.T) {
	e := caseBaselineProject(t)
	e.mustRun(e.root, "", "--", "true")
	if err := os.WriteFile(filepath.Join(e.root, ".envrc"), []byte("export A=2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	e.mustRun(e.root, "", "--", "true") // reports the finding

	if r := e.run(e.root, "", "--strict", "--", "true"); r.code == 0 || !strings.Contains(r.stderr, "strict") {
		t.Fatalf("--strict did not refuse: exit %d, %s", r.code, r.stderr)
	}
	if err := os.Remove(e.findingsPath()); err != nil {
		t.Fatal(err)
	}
	r := e.run(e.root, "", "--strict", "--", "true")
	if r.code != 0 || strings.Contains(r.stderr, "changed since the last clean session") {
		t.Errorf("--strict did not start after review: exit %d, %s", r.code, r.stderr)
	}
}

// caseSensitiveProject creates a project on a case-sensitive APFS disk
// image, which is what the macOS docs recommend.
func caseSensitiveProject(t *testing.T) *appleEnv {
	t.Helper()
	return caseSensitiveProjectWithConfig(t, openAppleConfigNoOptIn)
}

func caseSensitiveProjectWithConfig(t *testing.T, cfg string) *appleEnv {
	t.Helper()
	proj := filepath.Join(caseSensitiveVolume(t), "proj")
	if err := os.Mkdir(proj, 0o755); err != nil {
		t.Fatal(err)
	}
	return newAppleProjectAt(t, proj, cfg)
}

// caseSensitiveVolume mounts a case-sensitive APFS disk image for the test.
func caseSensitiveVolume(t *testing.T) string {
	t.Helper()
	mnt, err := os.MkdirTemp(os.Getenv("HOME"), ".asb-cs-")
	if err != nil {
		t.Fatal(err)
	}
	dmg := filepath.Join(t.TempDir(), "cs.dmg")
	out, err := exec.Command("hdiutil", "create", "-size", "200m", "-fs", "Case-sensitive APFS",
		"-volname", "ASBTest", dmg).CombinedOutput()
	if err != nil {
		_ = os.RemoveAll(mnt)
		t.Fatalf("hdiutil create: %v\n%s", err, out)
	}
	if out, err := exec.Command("hdiutil", "attach", dmg, "-nobrowse", "-mountpoint", mnt).CombinedOutput(); err != nil {
		_ = os.RemoveAll(mnt)
		t.Fatalf("hdiutil attach: %v\n%s", err, out)
	}
	t.Cleanup(func() {
		_ = exec.Command("hdiutil", "detach", mnt).Run()
		_ = os.RemoveAll(mnt)
	})
	return mnt
}

func TestAppleProtectedFilesOnCaseSensitiveVolume(t *testing.T) {
	e := caseSensitiveProject(t)
	// init writes and trusts .agent-sandbox/ (no TTY prompt).
	e.mustRun(e.root, "", "init")
	// Create every deny-list file before the first start, so all later runs
	// reuse the same mount plan and config hash as the working canary.
	if err := os.MkdirAll(filepath.Join(e.root, ".claude"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(e.root, ".git", "hooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	for rel, content := range map[string]string{
		".claude/settings.json": "{}\n",
		".git/hooks/x":          "#!/bin/sh\n",
	} {
		if err := os.WriteFile(filepath.Join(e.root, rel), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// Positive canary: an ordinary project file is writable in the same
	// sandbox, so the refusal loop below cannot pass vacuously if the whole
	// project mount were read-only.
	if got := e.mustRun(e.root, "", "--", "sh", "-c", "echo canary > canary.txt && cat canary.txt && rm canary.txt"); got != "canary\n" {
		t.Fatalf("project write canary = %q, want canary", got)
	}
	targets := []string{".git/config", ".git/hooks/x", ".claude/settings.json", ".agent-sandbox/config.toml"}
	for _, target := range targets {
		if _, err := os.Lstat(filepath.Join(e.root, target)); err != nil {
			t.Fatalf("protected target %s does not exist before the refusal check: %v", target, err)
		}
		script := "if echo x 2>/tmp/cmd.err >> " + target + "; then echo wrote; else echo refused; cat /tmp/cmd.err; fi"
		r := e.run(e.root, "", "--", "sh", "-c", script)
		if r.code != 0 || !strings.HasPrefix(r.stdout, "refused\n") || strings.Contains(r.stdout, "wrote") {
			t.Errorf("writing %s was not refused in a working sandbox: exit %d stdout %q stderr %q", target, r.code, r.stdout, r.stderr)
			continue
		}
		low := strings.ToLower(r.stdout + r.stderr)
		if !strings.Contains(low, "read-only") && !strings.Contains(low, "permission denied") {
			t.Errorf("writing %s failed without a read-only/permission refusal: %q", target, r.stdout)
		}
	}
}

// hostServer starts an HTTP server on the Mac that answers 200. It returns
// the port and a cleanup.
func hostServer(t *testing.T, bind string) (int, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", bind+":0")
	if err != nil {
		t.Fatalf("listening on %s: %v", bind, err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "host\n")
	})}
	go func() { _ = srv.Serve(ln) }()
	return ln.Addr().(*net.TCPAddr).Port, func() { _ = srv.Close() }
}

// peerServer starts a container on the default network with a live HTTP
// server and returns its address.
func peerServer(t *testing.T) string {
	t.Helper()
	addr, _ := peerServerOn(t, "default")
	return addr
}

// peerServerOn is peerServer on the given network; it also returns the
// peer's name, so a test can remove it before the network.
func peerServerOn(t *testing.T, network string) (string, string) {
	t.Helper()
	name := fmt.Sprintf("asb-it-peer-%d", time.Now().UnixNano())
	if out, err := exec.Command("container", "run", "-d", "--name", name, "--network", network,
		"python:3.12-slim", "python", "-m", "http.server", "8080", "--bind", "0.0.0.0").CombinedOutput(); err != nil {
		t.Fatalf("peer container: %v\n%s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("container", "delete", "--force", name).Run() })
	addr := ""
	for range 100 {
		var cs []struct {
			ID     string `json:"id"`
			Status struct {
				Networks []struct {
					IPv4 string `json:"ipv4Address"`
				} `json:"networks"`
			} `json:"status"`
		}
		out, _ := exec.Command("container", "list", "--all", "--format", "json").Output()
		_ = json.Unmarshal(out, &cs)
		for _, c := range cs {
			if c.ID == name && len(c.Status.Networks) > 0 {
				addr, _, _ = strings.Cut(c.Status.Networks[0].IPv4, "/")
			}
		}
		// Do not probe from the host: the test binary is not trusted by
		// macOS's application firewall. The peer proves itself inside its
		// own network namespace instead.
		if addr != "" {
			probe := exec.Command("container", "exec", name, "python", "-c",
				"import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/', timeout=2)")
			if probe.Run() == nil {
				return addr, name
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("peer %s never answered on %s:8080", name, addr)
	return "", ""
}

// curlCode is a shell fragment printing "name=<http code>" on success and
// "name=blocked" on any curl failure.
func curlCode(name, url string, extra ...string) string {
	return fmt.Sprintf(`if curl -sS %s -o /dev/null -w '%%{http_code}' --fail '%s' >/tmp/%s.out 2>/tmp/%s.err; then echo "%s=$(cat /tmp/%s.out)"; else echo "%s=blocked"; fi`,
		strings.Join(extra, " "), url, name, name, name, name, name)
}

// curlProbe prints the curl exit code, HTTP code and stderr so a test can
// tell an nftables reject (curl 7, "No route to host") from vmnet's
// accept-then-close (curl 52/56, "Empty reply from server").
func curlProbe(name, url string, extra ...string) string {
	return fmt.Sprintf(`curl -sS %s -o /tmp/%s.out -w '%%{http_code}' '%s' >/tmp/%s.code 2>/tmp/%s.err; rc=$?; echo "%s_rc=$rc"; echo "%s_code=$(cat /tmp/%s.code)"; echo "%s_err=$(cat /tmp/%s.err)"`,
		strings.Join(extra, " "), name, url, name, name, name, name, name, name, name)
}

const restrictedAppleConfig = "network = \"restricted\"\nresources = { memory = \"4g\", cpus = 2, pids = 512 }\nallow_case_insensitive_fs = true\n"

func TestAppleRestrictedNetwork(t *testing.T) {
	e := newAppleProjectAt(t, mustHomeDir(t), restrictedAppleConfig)

	gwPort, closeGW := hostServer(t, "0.0.0.0")
	defer closeGW()
	peer := peerServer(t)

	script := curlCode("https", "https://example.com", "-m 15") + "\n" +
		curlProbe("gw", fmt.Sprintf("http://'\"$gw\"':%d/", gwPort), "-m 3") + "\n" +
		curlCode("peer", fmt.Sprintf("http://%s:8080/", peer), "-m 5")
	got := e.mustRun(e.root, "", "--", "sh", "-c", ownGateway+script)
	if !strings.HasPrefix(got, "https=200\n") || !strings.Contains(got, "peer=blocked\n") {
		t.Errorf("restricted network:\n%s", got)
	}
	// The gateway is rejected by nftables: curl fails fast with EHOSTUNREACH
	// before vmnet can accept and close the connection. If the reject rule
	// were missing, this would look like open mode (empty reply, rc 52).
	if !strings.Contains(got, "gw_rc=7\n") || strings.Contains(got, "Empty reply") {
		t.Errorf("gateway was not rejected before vmnet accepted it:\n%s", got)
	}
}

// lanIPv4Probe finds a usable non-loopback host IPv4 address outside the
// vmnet pool and starts an HTTP listener on it. A missing address is reported
// as a clear environment-precondition skip; if an address exists but cannot
// be bound the test fails instead of silently skipping the probe.
func lanIPv4Probe(t *testing.T) (string, int, func()) {
	t.Helper()
	var candidates []string
	for _, p := range hostAddrs(t) {
		if p.Addr().Is4() && !p.Addr().IsLoopback() && !vmnetPool.Overlaps(p) {
			candidates = append(candidates, p.Addr().String())
		}
	}
	if len(candidates) == 0 {
		t.Skipf("environment precondition: no non-loopback host IPv4 address outside the vmnet pool %s; cannot exercise restricted-mode LAN blocking", vmnetPool)
	}
	var errs []string
	for _, addr := range candidates {
		port, closeFn, err := tryHostServer(addr)
		if err == nil {
			return addr, port, closeFn
		}
		errs = append(errs, fmt.Sprintf("%s: %v", addr, err))
	}
	t.Fatalf("host LAN IPv4 address(es) %v exist but no probe listener could bind: %s", candidates, strings.Join(errs, "; "))
	return "", 0, nil
}

// hostULAProbe finds a host ULA IPv6 address and starts an HTTP listener on
// it, with the same precondition/failure contract as lanIPv4Probe.
func hostULAProbe(t *testing.T) (string, func()) {
	t.Helper()
	ulaPrefix := netip.MustParsePrefix("fc00::/7")
	var candidates []string
	for _, p := range hostAddrs(t) {
		if p.Addr().Is6() && ulaPrefix.Contains(p.Addr()) && !p.Addr().IsLinkLocalUnicast() {
			candidates = append(candidates, p.Addr().String())
		}
	}
	if len(candidates) == 0 {
		t.Skipf("environment precondition: no host ULA IPv6 address in %s; cannot exercise restricted-mode ULA blocking", ulaPrefix)
	}
	var errs []string
	for _, addr := range candidates {
		port, closeFn, err := tryHostServer("[" + addr + "]")
		if err == nil {
			return fmt.Sprintf("[%s]:%d", addr, port), closeFn
		}
		errs = append(errs, fmt.Sprintf("%s: %v", addr, err))
	}
	t.Fatalf("host ULA IPv6 address(es) %v exist but no probe listener could bind: %s", candidates, strings.Join(errs, "; "))
	return "", nil
}

func TestAppleRestrictedNetworkLANIPv4(t *testing.T) {
	lanIP, lanPort, closeLAN := lanIPv4Probe(t)
	defer closeLAN()
	e := newAppleProjectAt(t, mustHomeDir(t), restrictedAppleConfig)
	script := curlCode("lan", fmt.Sprintf("http://%s:%d/", lanIP, lanPort), "-m 3")
	got := e.mustRun(e.root, "", "--", "sh", "-c", script)
	if !strings.Contains(got, "lan=blocked\n") {
		t.Errorf("LAN address %s:%d was not blocked:\n%s", lanIP, lanPort, got)
	}
}

func TestAppleRestrictedNetworkULA(t *testing.T) {
	ula, closeULA := hostULAProbe(t)
	defer closeULA()
	e := newAppleProjectAt(t, mustHomeDir(t), restrictedAppleConfig)
	script := curlCode("ula", "http://"+ula+"/", "-m 3", "-g")
	got := e.mustRun(e.root, "", "--", "sh", "-c", script)
	if !strings.Contains(got, "ula=blocked\n") {
		t.Errorf("ULA address %s was not blocked:\n%s", ula, got)
	}
}

func TestAppleAllowlistNetwork(t *testing.T) {
	cfg := "network = \"allowlist\"\nallow_domains = [\"example.com\"]\nresources = { memory = \"4g\", cpus = 2, pids = 512 }\nallow_case_insensitive_fs = true\n"
	e := newAppleProjectAt(t, mustHomeDir(t), cfg)
	peer := peerServer(t)

	script := curlCode("allowed", "https://example.com", "-m 15") + "\n" +
		curlCode("denied", "https://wikipedia.org", "-m 10") + "\n" +
		curlCode("peer", fmt.Sprintf("http://%s:8080/", peer), "-m 3")
	got := e.mustRun(e.root, "", "--", "sh", "-c", script)
	if want := "allowed=200\ndenied=blocked\npeer=blocked\n"; got != want {
		t.Errorf("allowlist network:\n got %q\nwant %q", got, want)
	}
}

// The allowlist works by rejecting everything except loopback in nftables,
// not just by setting proxy variables. Direct connections that bypass the
// proxy (including to an allowed domain, a public IP, the gateway/DNS
// forwarder, and direct DNS) must all fail while the proxied allowed domain
// still works. The gateway and direct IP probes require curl's rc 7
// ("No route to host", the nftables reject), not vmnet's accept-then-close.
func TestAppleAllowlistDirectConnectionsBlocked(t *testing.T) {
	cfg := "network = \"allowlist\"\nallow_domains = [\"example.com\"]\nresources = { memory = \"4g\", cpus = 2, pids = 512 }\nallow_case_insensitive_fs = true\n"
	e := newAppleProjectAt(t, mustHomeDir(t), cfg)
	gwPort, closeGW := hostServer(t, "0.0.0.0")
	defer closeGW()

	ips, err := net.LookupIP("example.com")
	if err != nil {
		t.Fatalf("resolving example.com on the host: %v", err)
	}
	directIP := ""
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			directIP = v4.String()
			break
		}
	}
	if directIP == "" {
		t.Fatal("example.com has no IPv4 address to probe directly")
	}
	script := ownGateway +
		curlCode("proxied", "https://example.com", "-m 15") + "\n" +
		curlProbe("direct_allowed", "https://example.com", "-m 15", "--noproxy '*'", "--resolve example.com:443:"+directIP) + "\n" +
		curlProbe("direct_ip", "https://1.1.1.1", "-m 5", "--noproxy '*'") + "\n" +
		curlProbe("direct_gateway", fmt.Sprintf("http://'\"$gw\"':%d/", gwPort), "-m 3", "--noproxy '*'") + "\n" +
		`if timeout 5 getent hosts example.com >/dev/null 2>&1; then echo "dns=resolved"; else echo "dns=blocked"; fi`
	got := e.mustRun(e.root, "", "--", "sh", "-c", script)
	for _, want := range []string{"proxied=200\n", "direct_allowed_rc=7\n", "direct_ip_rc=7\n", "direct_gateway_rc=7\n", "dns=blocked\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("allowlist direct connections lack %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "Empty reply") || strings.Contains(got, "direct_allowed_rc=0") || strings.Contains(got, "direct_ip_rc=0") || strings.Contains(got, "direct_gateway_rc=0") {
		t.Errorf("allowlist direct connections were not rejected by nftables:\n%s", got)
	}
}

// The allowlist proxy is the one process _init starts while it still has
// capabilities, and the image has setuid binaries: it must run as its own
// uid under no_new_privs and the seccomp filter, with nothing in its
// effective or permitted sets.
func TestAppleAllowlistProxyIsConfined(t *testing.T) {
	cfg := "network = \"allowlist\"\nallow_domains = [\"example.com\"]\nresources = { memory = \"4g\", cpus = 2, pids = 512 }\nallow_case_insensitive_fs = true\n"
	e := newAppleProjectAt(t, mustHomeDir(t), cfg)
	// The pattern's bracket keeps this script's own cmdline from matching.
	script := `for d in /proc/[0-9]*; do
  if tr '\0' ' ' < $d/cmdline 2>/dev/null | grep -q ' _prox[y] '; then
    echo found
    grep -E '^(Uid|NoNewPrivs|Seccomp|CapEff|CapPrm|CapAmb):' $d/status
  fi
done`
	got := e.mustRun(e.root, "", "--", "sh", "-c", script)
	want := "found\nUid:\t65533\t65533\t65533\t65533\n" +
		"CapPrm:\t0000000000000000\nCapEff:\t0000000000000000\nCapAmb:\t0000000000000000\n" +
		"NoNewPrivs:\t1\nSeccomp:\t2\n"
	if got != want {
		t.Errorf("proxy process state:\n got %q\nwant %q", got, want)
	}
}

func TestAppleOpenNetwork(t *testing.T) {
	e := newAppleProject(t)
	peer := peerServer(t)
	gwPort, closeGW := hostServer(t, "0.0.0.0")
	defer closeGW()
	// vmnet accepts the TCP connection to the gateway and closes it before
	// the Mac's listener sees a request, so a non-DNS port gets an empty
	// reply rather than a connect failure. This is the contrast that makes
	// the restricted-mode gateway assertion meaningful.
	script := curlCode("https", "https://example.com", "-m 15") + "\n" +
		curlCode("peer", fmt.Sprintf("http://%s:8080/", peer), "-m 5") + "\n" +
		curlProbe("gw", fmt.Sprintf("http://'\"$gw\"':%d/", gwPort), "-m 3")
	got := e.mustRun(e.root, "", "--", "sh", "-c", ownGateway+script)
	// The peer is on the default network: each sandbox has its own, so even
	// open mode cannot reach other containers, as on Linux.
	if !strings.HasPrefix(got, "https=200\npeer=blocked\n") {
		t.Errorf("open network:\n%s", got)
	}
	if !strings.Contains(got, "gw_rc=52\n") && !strings.Contains(got, "gw_rc=56\n") {
		t.Errorf("gateway did not show vmnet's accept-then-close in open mode:\n%s", got)
	}
}

// ownGateway sets $gw to the sandbox network's gateway (the Mac), which is
// also its nameserver.
const ownGateway = "gw=$(awk '/^nameserver/ {print $2; exit}' /etc/resolv.conf)\n"

// vmnetPool is where Apple container allocates sandbox networks.
var vmnetPool = netip.MustParsePrefix("192.168.64.0/18")

// networks lists the names of this project's Apple container networks.
func (e *appleEnv) networks() []string {
	var ns []struct {
		ID            string `json:"id"`
		Configuration struct {
			Labels map[string]string `json:"labels"`
		} `json:"configuration"`
	}
	out, _ := exec.Command("container", "network", "list", "--format", "json").Output()
	_ = json.Unmarshal(out, &ns)
	var mine []string
	for _, n := range ns {
		if n.Configuration.Labels[labels.ProjectID] == e.id {
			mine = append(mine, n.ID)
		}
	}
	return mine
}

// Each sandbox has its own network, as pasta gives each Linux sandbox its
// own namespace. A server next to sandbox A (a stand-in for A, on A's
// network) is reachable from A and not from sandbox B. stop removes it.
func TestAppleSandboxesHaveTheirOwnNetworks(t *testing.T) {
	a, b := newAppleProject(t), newAppleProject(t)
	a.mustRun(a.root, "", "--", "true")
	name := project.ContainerName(a.id, "default")
	if got := a.networks(); len(got) != 1 || got[0] != name {
		t.Fatalf("networks of A = %q, want [%s]", got, name)
	}
	peer, peerName := peerServerOn(t, name)
	probe := curlCode("peer", fmt.Sprintf("http://%s:8080/", peer), "-m 5")
	if got := a.mustRun(a.root, "", "--", "sh", "-c", probe); got != "peer=200\n" {
		t.Errorf("from A to its own network: %q", got)
	}
	if got := b.mustRun(b.root, "", "--", "sh", "-c", curlCode("https", "https://example.com", "-m 15")+"\n"+probe); got != "https=200\npeer=blocked\n" {
		t.Errorf("from B to A's network: %q", got)
	}
	if out, err := exec.Command("container", "delete", "--force", peerName).CombinedOutput(); err != nil {
		t.Fatalf("removing the peer: %v\n%s", err, out)
	}
	a.mustRun(a.root, "", "stop")
	if got := a.networks(); len(got) != 0 {
		t.Errorf("stop left networks %q", got)
	}
}

func mustHomeDir(t *testing.T) string {
	t.Helper()
	root, err := os.MkdirTemp(os.Getenv("HOME"), ".asb-it-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	return root
}

func hostAddrs(t *testing.T) []netip.Prefix {
	t.Helper()
	as, err := initd.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	return as
}

func tryHostServer(bind string) (int, func(), error) {
	ln, err := net.Listen("tcp", bind+":0")
	if err != nil {
		return 0, nil, err
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "host\n")
	})}
	go func() { _ = srv.Serve(ln) }()
	return ln.Addr().(*net.TCPAddr).Port, func() { _ = srv.Close() }, nil
}

type appleContainerInfo struct {
	ID            string `json:"id"`
	Configuration struct {
		Labels map[string]string `json:"labels"`
	} `json:"configuration"`
	Status struct {
		State string `json:"state"`
	} `json:"status"`
}

func (e *appleEnv) containers() []appleContainerInfo {
	e.t.Helper()
	var cs []appleContainerInfo
	out, err := exec.Command("container", "list", "--all", "--format", "json").Output()
	if err != nil {
		e.t.Fatal(err)
	}
	if err := json.Unmarshal(out, &cs); err != nil {
		e.t.Fatal(err)
	}
	var mine []appleContainerInfo
	for _, c := range cs {
		if c.Configuration.Labels[labels.ProjectID] == e.id {
			mine = append(mine, c)
		}
	}
	return mine
}

func (e *appleEnv) baseImageTag() string {
	e.t.Helper()
	var is []struct {
		Configuration struct {
			Name string `json:"name"`
		} `json:"configuration"`
	}
	out, err := exec.Command("container", "image", "list", "--format", "json").Output()
	if err != nil {
		e.t.Fatal(err)
	}
	if err := json.Unmarshal(out, &is); err != nil {
		e.t.Fatal(err)
	}
	for _, im := range is {
		if strings.HasPrefix(im.Configuration.Name, "localhost/agent-sandbox-base:") {
			return im.Configuration.Name
		}
	}
	return ""
}

func (e *appleEnv) projectImages() []string {
	e.t.Helper()
	var is []struct {
		Configuration struct {
			Name string `json:"name"`
		} `json:"configuration"`
	}
	out, err := exec.Command("container", "image", "list", "--format", "json").Output()
	if err != nil {
		e.t.Fatal(err)
	}
	if err := json.Unmarshal(out, &is); err != nil {
		e.t.Fatal(err)
	}
	var names []string
	prefix := "localhost/asb-" + e.id + ":"
	for _, im := range is {
		if strings.HasPrefix(im.Configuration.Name, prefix) {
			names = append(names, im.Configuration.Name)
		}
	}
	return names
}

func TestAppleIdleTimeoutStopsContainer(t *testing.T) {
	cfg := "network = \"open\"\nidle_timeout = \"6s\"\nresources = { memory = \"4g\", cpus = 2, pids = 512 }\nallow_case_insensitive_fs = true\n"
	e := newAppleProjectAt(t, mustHomeDir(t), cfg)
	e.mustRun(e.root, "", "--", "true")
	deadline := time.Now().Add(40 * time.Second)
	for {
		cs := e.containers()
		if len(cs) == 1 && cs[0].Status.State == "stopped" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("sandbox still %+v after the idle timeout", cs)
		}
		time.Sleep(time.Second)
	}
	// The next run removes the stopped container and starts fresh, silently.
	r := e.run(e.root, "", "--", "true")
	if r.code != 0 || r.stderr != "" {
		t.Errorf("restart after idle: exit %d, stderr %q", r.code, r.stderr)
	}
}

// Apple's CLI has no exit code for a stopped container. A sandbox killed
// from outside (its _init never logged the exit marker) is reported with its
// logs on the next run, as Linux reports a non-zero exit, not dropped silently.
func TestAppleKilledSandboxIsReported(t *testing.T) {
	e := newAppleProject(t)
	e.mustRun(e.root, "", "--", "true")
	name := project.ContainerName(e.id, "default")
	if out, err := exec.Command("container", "kill", "--signal", "KILL", name).CombinedOutput(); err != nil {
		t.Fatalf("container kill: %v: %s", err, out)
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		cs := e.containers()
		if len(cs) == 1 && cs[0].Status.State == "stopped" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("sandbox still %+v after kill", cs)
		}
		time.Sleep(time.Second)
	}
	r := e.run(e.root, "", "--", "true")
	if r.code != 0 || !strings.Contains(r.stderr, "stopped without reporting an exit code; its logs:") {
		t.Errorf("run after kill: exit %d, stderr %q", r.code, r.stderr)
	}
}

// A failed _init (here: a file bind target that is a directory) logs its
// error and exit marker; the next start reports the non-zero exit and logs
// and removes the failed container.
func TestAppleFailedInitLogsAreReported(t *testing.T) {
	srcDir, err := os.MkdirTemp(os.Getenv("HOME"), "asb-init-fail-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(srcDir) })
	src := filepath.Join(srcDir, "kind.yaml")
	if err := os.WriteFile(src, []byte("apiVersion: v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := openAppleConfig + "mounts = [{ src = " + strconv.Quote(src) + ", dst = \"~/.kube/config\", ro = true }]\n"
	e := newAppleProjectAt(t, mustHomeDir(t), cfg)
	e.mustRun(e.root, "", "--", "true")
	// Stop the first sandbox so the next run starts a fresh container and
	// runs _init again after the target is replaced by a directory.
	e.mustRun(e.root, "", "stop")
	target := filepath.Join(volstore.Root(e.dataHome), e.id, "home", ".kube", "config")
	if err := os.Remove(target); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	r := e.run(e.root, "", "--", "true")
	if r.code == 0 {
		t.Fatalf("sandbox started despite failing _init")
	}
	for _, want := range []string{"exited during startup", "file bind target", "exit status 1"} {
		if !strings.Contains(r.stderr, want) {
			t.Errorf("stderr lacks %q:\n%s", want, r.stderr)
		}
	}
	if cs := e.containers(); len(cs) != 0 {
		t.Errorf("failed container left behind: %+v", cs)
	}
}

func TestAppleParallelInvocationsShareOneContainer(t *testing.T) {
	e := newAppleProject(t)
	var wg sync.WaitGroup
	results := make([]result, 5)
	for i := range results {
		wg.Go(func() { results[i] = e.run(e.root, "", "--", "true") })
	}
	wg.Wait()
	for i, r := range results {
		if r.code != 0 {
			t.Errorf("invocation %d: exit %d: %s", i, r.code, r.stderr)
		}
	}
	if cs := e.containers(); len(cs) != 1 {
		t.Errorf("containers = %d, want 1", len(cs))
	}
}

func TestAppleSessionCountAndStop(t *testing.T) {
	e := newAppleProject(t)
	e.mustRun(e.root, "", "--", "sh", "-c", "sleep 60 >/dev/null 2>&1 &")
	// status asks the guest's _sessions, which counts the background sleep.
	deadline := time.Now().Add(10 * time.Second)
	sessions := ""
	for {
		out := e.mustRun(e.root, "", "status")
		lines := strings.Split(strings.TrimSpace(out), "\n")
		if len(lines) > 1 {
			f := strings.Fields(lines[1])
			if len(f) > 4 {
				sessions = f[4]
			}
		}
		if sessions == "1" || time.Now().After(deadline) {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if sessions != "1" {
		t.Errorf("status sessions = %q, want 1", sessions)
	}
	if r := e.run(e.root, "", "stop", "-n", "default"); r.code != 0 {
		t.Errorf("stop: exit %d, stderr %s", r.code, r.stderr)
	}
	if cs := e.containers(); len(cs) == 1 && cs[0].Status.State == "running" {
		t.Error("stop left the sandbox running")
	}
}

func (e *appleEnv) hostVolumeDirs() []volstore.Entry {
	e.t.Helper()
	ents, err := volstore.List(volstore.Root(e.dataHome))
	if err != nil {
		e.t.Fatal(err)
	}
	var mine []volstore.Entry
	for _, v := range ents {
		if v.ProjectID == e.id {
			mine = append(mine, v)
		}
	}
	return mine
}

func TestApplePruneProject(t *testing.T) {
	e := newAppleProject(t)
	e.mustRun(e.root, "", "init")
	e.mustRun(e.root, "", "--", "true")
	if got := e.projectImages(); len(got) != 1 {
		t.Fatalf("project images = %q, want 1", got)
	}

	// A decoy volume named like the project's own, without labels, stays.
	decoy := "asb-" + e.id + "-decoy"
	if out, err := exec.Command("container", "volume", "create", decoy).CombinedOutput(); err != nil {
		t.Fatalf("volume create: %v\n%s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("container", "volume", "delete", decoy).Run() })

	// Without --force a running sandbox keeps itself and its host volume dirs.
	e.mustRun(e.root, "", "prune", "all", "-y")
	if cs := e.containers(); len(cs) != 1 || cs[0].Status.State != "running" {
		t.Errorf("containers after prune without --force = %+v", cs)
	}
	if vs := e.hostVolumeDirs(); len(vs) == 0 {
		t.Error("prune removed the volumes of a running sandbox")
	}

	e.mustRun(e.root, "", "prune", "all", "-y", "--force")
	if cs := e.containers(); len(cs) != 0 {
		t.Errorf("containers after prune --force = %+v", cs)
	}
	if vs := e.hostVolumeDirs(); len(vs) != 0 {
		t.Errorf("host volume dirs after prune --force = %+v", vs)
	}
	if ns := e.networks(); len(ns) != 0 {
		t.Errorf("networks after prune --force = %q", ns)
	}
	if is := e.projectImages(); len(is) != 0 {
		t.Errorf("project images after prune --force = %q", is)
	}
	if _, err := os.Stat(filepath.Join(e.dataHome, "trust", e.id)); !os.IsNotExist(err) {
		t.Errorf("trust record survived prune: %v", err)
	}
	if exec.Command("container", "volume", "inspect", decoy).Run() != nil {
		t.Error("prune removed an unlabelled volume")
	}
}

func newAppleWorktreeProject(t *testing.T) *appleEnv {
	t.Helper()
	cfg := "network = \"open\"\nresources = { memory = \"4g\", cpus = 2, pids = 512 }\nallow_case_insensitive_fs = true\n"
	e := newAppleProjectAt(t, mustHomeDir(t), cfg)
	e.commitReadme()
	return e
}

// commitReadme gives the project a git identity and a first commit, which a
// worktree branches from.
func hostGit(t *testing.T, dir string, args ...string) []byte {
	t.Helper()
	out, err := (hostgit.Runner{}).Run(context.Background(), dir, args...)
	if err != nil {
		t.Fatalf("git %v in %s: %v", args, dir, err)
	}
	return out
}

func (e *appleEnv) commitReadme() {
	t := e.t
	t.Helper()
	for _, args := range [][]string{
		{"config", "user.email", "test@example.com"},
		{"config", "user.name", "Test"},
		{"config", "extensions.worktreeConfig", "true"},
	} {
		hostGit(t, e.root, args...)
	}
	if err := os.WriteFile(filepath.Join(e.root, "README.md"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"add", "README.md"}, {"commit", "-qm", "init"}} {
		hostGit(t, e.root, args...)
	}
}

func (e *appleEnv) worktreePath() string {
	return filepath.Join(e.dataHome, "worktrees", e.id, "wt")
}

func (e *appleEnv) wt(args ...string) result {
	return e.run(e.root, "", append([]string{"-n", "wt", "--git", "worktree", "--"}, args...)...)
}

// Each mounted tree has its own persisted case baseline, keyed by its path:
// two worktree sandboxes must not report each other's protected files as
// deleted or compare changes against the other tree.
func TestAppleCaseBaselinePerWorktreeTree(t *testing.T) {
	e := newAppleProjectAt(t, mustHomeDir(t), openAppleConfig)
	e.commitReadme()
	if err := os.WriteFile(filepath.Join(e.root, ".envrc"), []byte("export A=1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"add", ".envrc"}, {"commit", "-qm", "envrc"}} {
		hostGit(t, e.root, args...)
	}
	e.mustRun(e.root, "", "-n", "first", "--git", "worktree", "--", "true")
	e.mustRun(e.root, "", "-n", "second", "--git", "worktree", "--", "true")
	wt1 := filepath.Join(e.dataHome, "worktrees", e.id, "first")
	wt2 := filepath.Join(e.dataHome, "worktrees", e.id, "second")
	p1 := scan.TreeBaselinePath(e.dataHome, e.id, e.root, wt1)
	p2 := scan.TreeBaselinePath(e.dataHome, e.id, e.root, wt2)
	if p1 == p2 || p1 == scan.BaselinePath(e.dataHome, e.id) || p2 == scan.BaselinePath(e.dataHome, e.id) {
		t.Fatalf("baseline paths collide: %q, %q", p1, p2)
	}
	for _, p := range []string{p1, p2} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("baseline %s: %v", p, err)
		}
	}

	// A change through the case alias in the second worktree is reported
	// against the second tree's baseline.
	r := e.run(e.root, "", "-n", "second", "--git", "worktree", "--", "sh", "-c", "echo 'export B=2' > .ENVRC")
	if r.code != 0 || !strings.Contains(r.stderr, "changed since the last clean session") || !strings.Contains(r.stderr, filepath.Join(wt2, ".envrc")) {
		t.Fatalf("second worktree change not reported correctly: exit %d, stderr %q", r.code, r.stderr)
	}
	// The first worktree is clean against its own baseline: it reports none
	// of its own files as deleted/changed (the shared findings file may still
	// mention the second tree's unreviewed change).
	r = e.run(e.root, "", "-n", "first", "--git", "worktree", "--", "true")
	if r.code != 0 || strings.Contains(r.stderr, wt1) || strings.Contains(r.stderr, "deleted since the last clean session") {
		t.Errorf("first worktree saw the second tree's baseline: exit %d, stderr %q", r.code, r.stderr)
	}
}

func TestAppleWorktreeCommitsAndProtectedRefs(t *testing.T) {
	e := newAppleWorktreeProject(t)
	out := e.mustRun(e.root, "", "-n", "wt", "--git", "worktree", "--", "sh", "-c",
		"git rev-parse --abbrev-ref HEAD; pwd")
	if want := "asb/wt\n" + e.worktreePath() + "\n"; out != want {
		t.Fatalf("worktree session = %q, want %q", out, want)
	}
	e.mustRun(e.root, "", "-n", "wt", "--git", "worktree", "--", "sh", "-c",
		"echo x > f && git add f && git commit -qm work")
	if out := hostGit(t, e.worktreePath(), "log", "-1", "--format=%s"); string(out) != "work\n" {
		t.Errorf("host sees commit = %q", out)
	}
	// Only asb/* refs are writable: the initial branch stays read-only. Its
	// name depends on the git configuration/environment (main, master, ...).
	branch := strings.TrimSpace(string(hostGit(t, e.root, "rev-parse", "--abbrev-ref", "HEAD")))
	if branch == "" || branch == "HEAD" {
		t.Fatalf("cannot determine initial branch name: %q", branch)
	}
	ref := "refs/heads/" + branch
	r := e.wt("sh", "-c", "git update-ref "+ref+" HEAD")
	if r.code == 0 {
		t.Errorf("updating %s succeeded", ref)
	}
	hostBranch := hostGit(t, e.root, "rev-parse", ref)
	host := hostGit(t, e.root, "rev-parse", "HEAD")
	if string(hostBranch) != string(host) {
		t.Errorf("host branch %s moved: %q, want %q", branch, hostBranch, host)
	}
	// The worktree's .git file is read-only.
	if r := e.wt("sh", "-c", "echo x >> .git"); r.code == 0 {
		t.Error("writing the worktree .git file succeeded")
	}
}

// The data dir is on the case-insensitive home disk; worktrees of a project
// on a case-sensitive volume go to that volume, so worktree mode works there
// without the allow_case_insensitive_fs opt-in.
func TestAppleWorktreeOnCaseSensitiveVolume(t *testing.T) {
	e := caseSensitiveProject(t)
	e.commitReadme()
	want := filepath.Join(filepath.Dir(e.root), ".agent-sandbox-worktrees", e.id, "wt")
	out := e.mustRun(e.root, "", "-n", "wt", "--git", "worktree", "--", "sh", "-c",
		"git rev-parse --abbrev-ref HEAD; pwd; echo x > f && git add f && git commit -qm work")
	if out != "asb/wt\n"+want+"\n" {
		t.Fatalf("worktree session = %q, want branch asb/wt in %s", out, want)
	}
	if out := hostGit(t, want, "log", "-1", "--format=%s"); string(out) != "work\n" {
		t.Errorf("host sees commit = %q", out)
	}
	if list := e.mustRun(e.root, "", "worktree", "list"); !strings.Contains(list, want) {
		t.Errorf("worktree list = %q, want %s", list, want)
	}
	// The volume's worktree folder is protected like the data dir.
	if r := e.run(filepath.Dir(want), "", "--", "true"); r.code == 0 || !strings.Contains(r.stderr, "protected") {
		t.Errorf("running inside the worktree folder: code %d, stderr %q", r.code, r.stderr)
	}
	e.mustRun(e.root, "", "stop", "-n", "wt")
	e.mustRun(e.root, "", "worktree", "rm", "wt")
	if _, err := os.Stat(want); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("after worktree rm, %s: %v", want, err)
	}
}

// A worktree made in the data dir before worktrees moved to the project's
// volume is not moved: the run says how to replace it, regardless of
// allow_case_insensitive_fs.
func TestAppleOldWorktreeInDataDirIsExplained(t *testing.T) {
	volume := caseSensitiveVolume(t)
	for _, tc := range []struct {
		name string
		cfg  string
	}{
		{"without opt-in", openAppleConfigNoOptIn},
		{"with opt-in", openAppleConfig},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := filepath.Join(volume, tc.name)
			if err := os.Mkdir(root, 0o755); err != nil {
				t.Fatal(err)
			}
			e := newAppleProjectAt(t, root, tc.cfg)
			e.commitReadme()
			old := e.worktreePath()
			hostGit(t, e.root, "worktree", "add", "-q", "-b", "asb/wt", old, "HEAD")
			r := e.wt("true")
			if r.code == 0 {
				t.Fatal("a session in the old worktree started")
			}
			for _, want := range []string{old, "agent-sandbox worktree rm wt", ".agent-sandbox-worktrees"} {
				if !strings.Contains(r.stderr, want) {
					t.Errorf("stderr %q does not contain %q", r.stderr, want)
				}
			}
			if list := e.mustRun(e.root, "", "worktree", "list"); !strings.Contains(list, old) {
				t.Errorf("worktree list = %q, want %s", list, old)
			}
			e.mustRun(e.root, "", "worktree", "rm", "wt")
			if _, err := os.Stat(old); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("after worktree rm, %s: %v", old, err)
			}
		})
	}
}

// Worktrees of projects on a case-sensitive volume go to its root, so a
// project at the root would contain them: it is refused in any git mode.
func TestAppleProjectAtVolumeRootRefused(t *testing.T) {
	e := newAppleProjectAt(t, caseSensitiveVolume(t), openAppleConfigNoOptIn)
	r := e.run(e.root, "", "--", "true")
	if r.code == 0 || !strings.Contains(r.stderr, "folder on the volume") {
		t.Errorf("code %d, stderr %q", r.code, r.stderr)
	}
}

func TestAppleReadOnlyFileMount(t *testing.T) {
	srcDir, err := os.MkdirTemp(os.Getenv("HOME"), "asb-kube-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(srcDir) })
	src := filepath.Join(srcDir, "kind.yaml")
	if err := os.WriteFile(src, []byte("apiVersion: v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := openAppleConfig + "mounts = [{ src = " + strconv.Quote(src) + ", dst = \"~/.kube/config\", ro = true }]\n"
	e := newAppleProjectAt(t, mustHomeDir(t), cfg)
	if got := e.mustRun(e.root, "", "--", "cat", os.Getenv("HOME")+"/.kube/config"); got != "apiVersion: v1\n" {
		t.Errorf("read-only mount content = %q", got)
	}
	if r := e.run(e.root, "", "--", "sh", "-c", "echo x >> ~/.kube/config"); r.code == 0 {
		t.Error("writing the read-only file mount succeeded")
	}
	cs := e.containers()
	if len(cs) != 1 {
		t.Fatalf("containers = %+v", cs)
	}
	staged := filepath.Join(e.dataHome, "staged", cs[0].ID)
	if _, err := os.Stat(staged); err != nil {
		t.Errorf("staged copy missing while the sandbox runs: %v", err)
	}
	e.mustRun(e.root, "", "stop")
	if _, err := os.Stat(staged); !os.IsNotExist(err) {
		t.Errorf("staged copy survived stop: %v", err)
	}

	// A fresh sandbox stages again; prune removes it with the container.
	e.mustRun(e.root, "", "--", "true")
	cs = e.containers()
	if len(cs) != 1 {
		t.Fatalf("containers after restart = %+v", cs)
	}
	staged = filepath.Join(e.dataHome, "staged", cs[0].ID)
	if _, err := os.Stat(staged); err != nil {
		t.Errorf("staged copy missing for the restarted sandbox: %v", err)
	}
	e.mustRun(e.root, "", "prune", "all", "-y", "--force")
	if _, err := os.Stat(staged); !os.IsNotExist(err) {
		t.Errorf("staged copy survived prune: %v", err)
	}
}

// A read-only file mounted inside another mount's directory is the file of
// its own source, not the same-named file of that directory, and the directory's
// own file stays as it is on the host.
func TestAppleReadOnlyFileInsideAnotherMount(t *testing.T) {
	base, err := os.MkdirTemp(os.Getenv("HOME"), "asb-nest-")
	if err != nil {
		t.Fatal(err)
	}
	if base, err = filepath.EvalSymlinks(base); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	data := filepath.Join(base, "data")
	if err := os.Mkdir(data, 0o755); err != nil {
		t.Fatal(err)
	}
	inner := filepath.Join(data, "x.conf")
	outer := filepath.Join(base, "x.conf")
	if err := os.WriteFile(inner, []byte("inner\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(outer, []byte("outer\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := openAppleConfig + "mounts = [{ src = " + strconv.Quote(data) + ", dst = \"~/data\" }, " +
		"{ src = " + strconv.Quote(outer) + ", dst = \"~/data/x.conf\", ro = true }]\n"
	e := newAppleProjectAt(t, mustHomeDir(t), cfg)
	f := os.Getenv("HOME") + "/data/x.conf"
	if got := e.mustRun(e.root, "", "--", "cat", f); got != "outer\n" {
		t.Errorf("guest file = %q, want the source of the read-only mount", got)
	}
	if r := e.run(e.root, "", "--", "sh", "-c", "echo x >> "+f); r.code == 0 {
		t.Error("writing the read-only file mount succeeded")
	}
	if b, _ := os.ReadFile(inner); string(b) != "inner\n" {
		t.Errorf("the directory's own file changed: %q", b)
	}
	if b, _ := os.ReadFile(outer); string(b) != "outer\n" {
		t.Errorf("the mount source changed: %q", b)
	}
}

// The directories _init creates for a file mount belong to the session user
// (the owner of the home volume), not to root: a tool must be able to write
// next to ~/.kube/config.
func TestAppleSessionCanWriteNextToFileMount(t *testing.T) {
	srcDir, err := os.MkdirTemp(os.Getenv("HOME"), "asb-kube-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(srcDir) })
	src := filepath.Join(srcDir, "kind.yaml")
	if err := os.WriteFile(src, []byte("apiVersion: v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := openAppleConfig + "mounts = [{ src = " + strconv.Quote(src) + ", dst = \"~/.kube/config\", ro = true }]\n"
	e := newAppleProjectAt(t, mustHomeDir(t), cfg)
	got := e.mustRun(e.root, "", "--", "sh", "-c",
		"mkdir ~/.kube/cache && echo x > ~/.kube/cache/entry && cat ~/.kube/cache/entry; stat -c %u ~/.kube; id -u")
	uid := strconv.Itoa(os.Getuid())
	if want := "x\n" + uid + "\n" + uid + "\n"; got != want {
		t.Errorf("session next to the mount = %q, want %q", got, want)
	}
}

// A read-write file mount behaves as podman's single-file bind mount on
// Linux: writes in place reach the host file and back, also after the host
// looks the file up by its own path; replacing it by rename fails, so an
// editor's atomic save does too. Its directory is shared only until
// _init has bound the file: sessions cannot reach the file's siblings.
func TestAppleReadWriteFileMount(t *testing.T) {
	srcDir, err := os.MkdirTemp(os.Getenv("HOME"), "asb-rw-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(srcDir) })
	src := filepath.Join(srcDir, "settings.json")
	if err := os.WriteFile(src, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "sibling-secret"), []byte("s\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := openAppleConfig + "mounts = [{ src = " + strconv.Quote(src) + ", dst = \"~/.tool/settings.json\" }]\n"
	e := newAppleProjectAt(t, mustHomeDir(t), cfg)
	f := os.Getenv("HOME") + "/.tool/settings.json"
	if got := e.mustRun(e.root, "", "--", "sh", "-c", "cat "+f+" && echo guest >> "+f); got != "{}\n" {
		t.Errorf("read-write mount content = %q", got)
	}
	if b, _ := os.ReadFile(src); string(b) != "{}\nguest\n" {
		t.Errorf("host file after a guest write = %q", b)
	}
	for i := range 3 {
		want := fmt.Sprintf("host%d\n", i)
		if err := os.WriteFile(src, []byte(want), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(src); err != nil {
			t.Fatal(err)
		}
		if got := e.mustRun(e.root, "", "--", "cat", f); got != want {
			t.Errorf("guest view after host write %d = %q", i, got)
		}
	}
	probe := "ls -A /run/asb-shares/0; echo mounts=$(grep -c asb-shares /proc/self/mountinfo)"
	got := e.mustRun(e.root, "", "--", "sh", "-c", probe)
	if got != "mounts=0\n" {
		t.Errorf("the shared directory is reachable from a session:\n%s", got)
	}
	r := e.run(e.root, "", "--", "sh", "-c", "echo new > ~/settings.tmp && mv ~/settings.tmp "+f)
	// EACCES here (the mount point's parent is _init's, as podman's is),
	// EBUSY where the parent is writable: either way the host file stays.
	if r.code == 0 {
		t.Errorf("rename over the mount succeeded: %q", r.stderr)
	}
	e.mustRun(e.root, "", "stop")
	if b, err := os.ReadFile(src); err != nil || string(b) != "host2\n" {
		t.Errorf("host file after stop = %q, %v", b, err)
	}
}

// A sandbox that stopped (idle timeout) is replaced on the next run. Its
// staged file mounts must be staged for the replacement, not removed with
// the old container after being prepared for the new one.
func TestAppleFileMountsSurviveIdleRestart(t *testing.T) {
	srcDir, err := os.MkdirTemp(os.Getenv("HOME"), "asb-kube-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(srcDir) })
	src := filepath.Join(srcDir, "kind.yaml")
	if err := os.WriteFile(src, []byte("apiVersion: v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := openAppleConfig + "idle_timeout = \"6s\"\n" +
		"mounts = [{ src = " + strconv.Quote(src) + ", dst = \"~/.kube/config\", ro = true }]\n"
	e := newAppleProjectAt(t, mustHomeDir(t), cfg)
	e.mustRun(e.root, "", "--", "true")
	deadline := time.Now().Add(40 * time.Second)
	for {
		cs := e.containers()
		if len(cs) == 1 && cs[0].Status.State == "stopped" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("sandbox still %+v after the idle timeout", cs)
		}
		time.Sleep(time.Second)
	}
	r := e.run(e.root, "", "--", "cat", os.Getenv("HOME")+"/.kube/config")
	if r.code != 0 || r.stdout != "apiVersion: v1\n" {
		t.Errorf("after idle restart: exit %d, stdout %q, stderr %q", r.code, r.stdout, r.stderr)
	}
}

// An initialized named volume from an earlier version is migrated into the
// host-directory-backed home state: its contents (including hidden and
// nested entries) appear in $HOME, the old volume is removed, and the host
// directory is complete/ready.
func TestAppleMigratesOldNamedVolume(t *testing.T) {
	e := newAppleProject(t)
	baseTag := e.baseImageTag()
	if baseTag == "" {
		e.mustRun(e.root, "", "build")
		baseTag = e.baseImageTag()
	}
	if baseTag == "" {
		t.Fatal("no localhost/agent-sandbox-base image tag found")
	}
	vol := mounts.VolumeName(e.id, "home")
	create := append([]string{"volume", "create"},
		labels.Args(labels.Volume(project.Project{Root: e.root, ID: e.id}))...)
	create = append(create, vol)
	if out, err := exec.Command("container", create...).CombinedOutput(); err != nil {
		t.Fatalf("creating old volume: %v\n%s", err, out)
	}
	fill := fmt.Sprintf(`set -e
touch /v/.agent-sandbox-volume
printf 'legacy\n' > /v/legacy.txt
chmod 640 /v/legacy.txt
mkdir -p /v/nested
printf 'nested\n' > /v/nested/file
printf 'hidden\n' > /v/.hidden
chown -R %d:%d /v
`, os.Getuid(), os.Getgid())
	if out, err := exec.Command("container", "run", "--rm",
		"--cap-drop", "ALL", "--cap-add", "CHOWN", "--cap-add", "DAC_OVERRIDE",
		"--network", "none", "-v", vol+":/v", baseTag, "sh", "-c", fill,
	).CombinedOutput(); err != nil {
		t.Fatalf("filling old volume: %v\n%s", err, out)
	}

	got := e.mustRun(e.root, "", "--", "sh", "-c", "cat ~/legacy.txt; cat ~/nested/file; cat ~/.hidden")
	if got != "legacy\nnested\nhidden\n" {
		t.Errorf("migrated home contents = %q", got)
	}
	if err := exec.Command("container", "volume", "inspect", vol).Run(); err == nil {
		t.Error("old named volume still exists after migration")
	}
	ents := e.hostVolumeDirs()
	var home *volstore.Entry
	for i := range ents {
		if ents[i].Suffix == "home" {
			home = &ents[i]
		}
	}
	if home == nil {
		t.Fatalf("migrated host home dir missing: %+v", ents)
	}
	projectDir, err := volstore.ProjectDir(volstore.Root(e.dataHome), e.id)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := volstore.Complete(projectDir, "home"); err != nil || !ok {
		t.Errorf("migrated host volume not complete/ready: %v, %v", ok, err)
	}
	if b, err := os.ReadFile(filepath.Join(home.Path, "legacy.txt")); err != nil || string(b) != "legacy\n" {
		t.Errorf("host legacy.txt = %q, %v", b, err)
	}
	if fi, err := os.Stat(filepath.Join(home.Path, "legacy.txt")); err != nil || fi.Mode().Perm() != 0o640 {
		t.Errorf("host legacy.txt mode = %v, %v", fi, err)
	}
	for rel, want := range map[string]string{
		"nested/file": "nested\n",
		".hidden":     "hidden\n",
	} {
		if b, err := os.ReadFile(filepath.Join(home.Path, rel)); err != nil || string(b) != want {
			t.Errorf("host %s = %q, %v", rel, b, err)
		}
	}
}

func TestAppleCachesAndHomeSeed(t *testing.T) {
	e := newAppleProjectAt(t, mustHomeDir(t), openAppleConfig+"caches = [\"go\"]\n")
	seedDir := filepath.Join(e.cfgHome, "agent-sandbox", "home")
	if err := os.MkdirAll(seedDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(seedDir, "seed.txt"), []byte("seeded\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got := e.mustRun(e.root, "", "--", "sh", "-c",
		"cat ~/seed.txt; touch $GOCACHE/x $GOMODCACHE/y && echo caches-ok")
	if got != "seeded\ncaches-ok\n" {
		t.Errorf("seed/caches = %q", got)
	}
	ents := e.hostVolumeDirs()
	if len(ents) != 3 {
		t.Errorf("host volume dirs = %+v, want home + 2 go caches", ents)
	}
}

// Two concurrent sandboxes of one project bind the same per-project host
// home/cache directories (spec 3.5), so they can run at the same time and
// share login/history/cache state without Apple's one-VM-per-volume limit.
func TestAppleConcurrentSandboxesShareProjectState(t *testing.T) {
	e := newAppleProjectAt(t, mustHomeDir(t), openAppleConfig+"caches = [\"go\"]\n")
	done := make(chan result, 1)
	go func() {
		done <- e.run(e.root, "", "-n", "a", "--", "sh", "-c",
			"echo from-a > ~/shared.txt; touch $GOCACHE/a $GOMODCACHE/a; while [ ! -e ~/done ]; do sleep 0.2; done")
	}()
	// Wait until the first sandbox has written its shared home state while
	// its first session is still running.
	shared := filepath.Join(volstore.Root(e.dataHome), e.id, "home", "shared.txt")
	deadline := time.Now().Add(60 * time.Second)
	for {
		if b, err := os.ReadFile(shared); err == nil && string(b) == "from-a\n" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("first sandbox never wrote shared home state at %s", shared)
		}
		time.Sleep(250 * time.Millisecond)
	}
	out := e.mustRun(e.root, "", "-n", "b", "--", "sh", "-c",
		"cat ~/shared.txt; test -f $GOCACHE/a && test -f $GOMODCACHE/a && touch $GOCACHE/b $GOMODCACHE/b && echo b-ok; touch ~/done")
	if want := "from-a\nb-ok\n"; out != want {
		t.Errorf("second sandbox shared state = %q, want %q", out, want)
	}
	r := <-done
	if r.code != 0 {
		t.Errorf("first concurrent session: exit %d, stderr %q", r.code, r.stderr)
	}
	out = e.mustRun(e.root, "", "-n", "a", "--", "sh", "-c",
		"cat ~/shared.txt; test -f $GOCACHE/b && test -f $GOMODCACHE/b && echo caches-shared")
	if want := "from-a\ncaches-shared\n"; out != want {
		t.Errorf("first sandbox did not see second's state: %q, want %q", out, want)
	}
	cs := e.containers()
	if len(cs) != 2 {
		t.Fatalf("containers = %+v, want 2 concurrent sandboxes", cs)
	}
	for _, c := range cs {
		if c.Status.State != "running" {
			t.Errorf("sandbox %s state = %q, want running", c.ID, c.Status.State)
		}
	}
	if ents := e.hostVolumeDirs(); len(ents) != 3 {
		t.Errorf("host volume dirs = %+v, want shared home + 2 caches", ents)
	}
	out = e.mustRun(e.root, "", "status", "--all")
	for _, name := range []string{
		mounts.VolumeName(e.id, "home"),
		mounts.VolumeName(e.id, "go-mod"),
		mounts.VolumeName(e.id, "go-build"),
	} {
		if !strings.Contains(out, name) {
			t.Errorf("status --all lacks %s:\n%s", name, out)
		}
	}
}

func TestAppleProjectContainerfile(t *testing.T) {
	e := newAppleProject(t)
	e.mustRun(e.root, "", "init")
	cf := "ARG BASE_IMAGE\nFROM ${BASE_IMAGE}\nRUN dnf -y install golang && dnf clean all\n"
	if err := os.WriteFile(filepath.Join(e.root, ".agent-sandbox", "Containerfile"), []byte(cf), 0o644); err != nil {
		t.Fatal(err)
	}
	c, err := trust.Evaluate(e.root, trust.NewStore(e.dataHome, e.id))
	if err != nil {
		t.Fatal(err)
	}
	if c.State != trust.Untrusted {
		t.Fatalf("edited Containerfile state = %v", c.State)
	}
	if err := c.Approve(); err != nil {
		t.Fatal(err)
	}
	out := e.mustRun(e.root, "", "--", "go", "version")
	if !strings.HasPrefix(out, "go version go") {
		t.Errorf("go version = %q", out)
	}
}

// filesContaining scans small files only: a container dir also holds its VM
// disk image, which must not be read into the test process.
func filesContaining(root, value string) []string {
	var found []string
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		fi, err := d.Info()
		if err != nil || fi.Size() > 8<<20 {
			return nil
		}
		b, err := os.ReadFile(path)
		if err == nil && strings.Contains(string(b), value) {
			found = append(found, path)
		}
		return nil
	})
	return found
}

func TestAppleSessionSecretsArePerExec(t *testing.T) {
	e := newAppleProject(t)
	const key = "ASB_TEST_SECRET"
	const first = "asb-secret-one-0123456789"
	const second = "asb-secret-two-0123456789"
	secretsPath := filepath.Join(e.cfgHome, "agent-sandbox", "secrets.env")
	write := func(value string) {
		t.Helper()
		if err := os.WriteFile(secretsPath, []byte(key+"="+value+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	write(first)
	if got := e.mustRun(e.root, "", "--", "sh", "-c", `printf %s "$`+key+`"`); got != first {
		t.Fatalf("first session secret = %q", got)
	}

	// Editing secrets takes effect on the next session without a restart:
	// the file is no longer part of the run config or its hash.
	write(second)
	if got := e.mustRun(e.root, "", "--", "sh", "-c", `printf %s "$`+key+`"`); got != second {
		t.Fatalf("second session secret = %q", got)
	}

	assertSecretsNotPersisted(t, e, first, second)
}

// assertSecretsNotPersisted checks that the container's config and logs do
// not hold any of values. These are the paths container 1.7.1 actually
// persists (the top-level logs/ and runtime-configuration.json of older
// assumptions do not exist).
func assertSecretsNotPersisted(t *testing.T, e *appleEnv, values ...string) {
	t.Helper()
	name := project.ContainerName(e.id, "default")
	root := filepath.Join(os.Getenv("HOME"), "Library", "Application Support", "com.apple.container")
	containerDir := filepath.Join(root, "containers", name)
	stateFile := filepath.Join(root, "state.json")
	for _, path := range []string{containerDir, stateFile} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("expected persisted path %s: %v", path, err)
		}
	}
	for _, f := range []string{"config.json", "runtime-configuration.json", "stdio.log", "vminitd.log"} {
		if _, err := os.Stat(filepath.Join(containerDir, f)); err != nil {
			t.Errorf("expected persisted container file %s: %v", f, err)
		}
	}
	for _, path := range []string{containerDir, stateFile} {
		for _, value := range values {
			for _, found := range filesContaining(path, value) {
				t.Errorf("secret persisted in %s", found)
			}
		}
	}
}

// Spec 13.7: with secrets_store = "keychain", a dummy ASB_TEST_KEY in the
// real Keychain (the service agent-sandbox derives for this isolated config
// dir, never the user's default one) reaches the session through the exec
// environment, is not persisted in the container's files or a secrets.env,
// and a removed item is gone from the next session.
func TestAppleSessionSecretsFromKeychain(t *testing.T) {
	if _, err := os.Stat(secrets.SecurityPath); err != nil {
		t.Skip(secrets.SecurityPath + " is not available")
	}
	root, err := os.MkdirTemp(os.Getenv("HOME"), ".asb-it-")
	if err != nil {
		t.Fatal(err)
	}
	if root, err = filepath.EvalSymlinks(root); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	e := newAppleProjectAt(t, root, openAppleConfig+"secrets_store = \"keychain\"\n")
	cfgDir := filepath.Join(e.cfgHome, "agent-sandbox")
	service := secrets.ServiceFor(paths.Paths{ConfigDir: cfgDir, Home: os.Getenv("HOME")})
	if service == "agent-sandbox" {
		t.Fatalf("isolated config dir %s maps to the default Keychain service", cfgDir)
	}
	store := secrets.NewKeychainStore(secrets.ExecRunner{}, service)
	const key = "ASB_TEST_KEY"
	value := fmt.Sprintf("asb-keychain-dummy-%d", time.Now().UnixNano())
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	t.Cleanup(func() {
		c, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = store.Remove(c, key)
	})
	if err := store.Set(ctx, key, value); err != nil {
		t.Fatalf("setting the dummy Keychain item: %v", err)
	}

	if got := e.mustRun(e.root, "", "--", "sh", "-c", `printf %s "$`+key+`"`); got != value {
		t.Fatalf("session %s = %q, want the Keychain value", key, got)
	}
	if _, err := os.Lstat(filepath.Join(cfgDir, "secrets.env")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("secrets.env exists with the Keychain store: %v", err)
	}
	assertSecretsNotPersisted(t, e, value)

	if err := store.Remove(ctx, key); err != nil {
		t.Fatal(err)
	}
	if got := e.mustRun(e.root, "", "--", "sh", "-c", `printf %s "${`+key+`-unset}"`); got != "unset" {
		t.Errorf("removed Keychain item still in the next session: %q", got)
	}
}

// Renaming the parent of nested read-only overlays inside the project is
// refused with EBUSY; the host files remain unchanged.
func TestAppleDenyListParentRenameRefused(t *testing.T) {
	e := newAppleProject(t)
	if err := os.MkdirAll(filepath.Join(e.root, ".claude", "hooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.root, ".claude", "settings.json"), []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.root, ".claude", "hooks", "pre-commit"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if r := e.run(e.root, "", "--", "mv", ".claude", ".claude2"); r.code == 0 {
		t.Fatalf("renaming .claude succeeded: %q %q", r.stdout, r.stderr)
	}
	if _, err := os.Lstat(filepath.Join(e.root, ".claude2")); !os.IsNotExist(err) {
		t.Errorf("renamed protected parent exists on the host: %v", err)
	}
	if r := e.run(e.root, "", "--", "sh", "-c", "echo evil > .claude/hooks/pre-commit"); r.code == 0 {
		t.Error("writing the protected hook succeeded")
	}
	if b, err := os.ReadFile(filepath.Join(e.root, ".claude", "settings.json")); err != nil || string(b) != "{}\n" {
		t.Errorf("protected settings changed: %q, %v", b, err)
	}
}

// A read-only config file nested inside an external read-write directory
// mount refuses renaming its parent directory too.
func TestAppleConfigROMountParentRenameRefused(t *testing.T) {
	base, err := os.MkdirTemp(os.Getenv("HOME"), "asb-nest-")
	if err != nil {
		t.Fatal(err)
	}
	if base, err = filepath.EvalSymlinks(base); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	data := filepath.Join(base, "data")
	sub := filepath.Join(data, "sub")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	inner := filepath.Join(sub, "x.conf")
	outer := filepath.Join(base, "outer.conf")
	if err := os.WriteFile(inner, []byte("inner\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(outer, []byte("outer\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := openAppleConfig + "mounts = [{ src = " + strconv.Quote(data) + ", dst = \"~/data\" }, " +
		"{ src = " + strconv.Quote(outer) + ", dst = \"~/data/sub/x.conf\", ro = true }]\n"
	e := newAppleProjectAt(t, mustHomeDir(t), cfg)
	if got := e.mustRun(e.root, "", "--", "cat", os.Getenv("HOME")+"/data/sub/x.conf"); got != "outer\n" {
		t.Fatalf("nested read-only file = %q, want outer", got)
	}
	if r := e.run(e.root, "", "--", "mv", os.Getenv("HOME")+"/data/sub", os.Getenv("HOME")+"/data/sub2"); r.code == 0 {
		t.Fatalf("renaming nested mount parent succeeded: %q %q", r.stdout, r.stderr)
	}
	if r := e.run(e.root, "", "--", "sh", "-c", "echo evil > ~/data/sub/x.conf"); r.code == 0 {
		t.Error("writing the read-only nested file succeeded")
	}
	if b, _ := os.ReadFile(inner); string(b) != "inner\n" {
		t.Errorf("inner host file changed: %q", b)
	}
	if b, _ := os.ReadFile(outer); string(b) != "outer\n" {
		t.Errorf("outer host file changed: %q", b)
	}
}

// A session-planted symlink in the persistent home volume must not redirect
// a configured directory mount destination onto a reserved guest path.
func TestAppleHomeVolumeSymlinkMountTargetRefused(t *testing.T) {
	srcDir, err := os.MkdirTemp(os.Getenv("HOME"), "asb-mount-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(srcDir) })
	if err := os.WriteFile(filepath.Join(srcDir, "marker"), []byte("ok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := openAppleConfig + "mounts = [{ src = " + strconv.Quote(srcDir) + ", dst = \"~/tools/bin\" }]\n"
	e := newAppleProjectAt(t, mustHomeDir(t), cfg)
	e.mustRun(e.root, "", "--", "true")
	e.mustRun(e.root, "", "stop")
	homeDir := filepath.Join(volstore.Root(e.dataHome), e.id, "home")
	if err := os.RemoveAll(filepath.Join(homeDir, "tools")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/opt/agent-sandbox", filepath.Join(homeDir, "tools")); err != nil {
		t.Fatal(err)
	}
	r := e.run(e.root, "", "--", "true")
	if r.code == 0 {
		t.Fatalf("sandbox started with a symlinked home-volume mount parent: %q", r.stderr)
	}
	if !strings.Contains(strings.ToLower(r.stderr), "symlink") {
		t.Errorf("refusal does not mention the symlink: %q", r.stderr)
	}
}

// A read-only file overlay under the persistent home volume (the README
// ~/.kube/config example) has its parent directory locked against rename by
// _init --lock-ancestor, so a session cannot move the mount away and write a
// new file at the protected path.
func TestAppleHomeVolumeOverlayParentRenameRefused(t *testing.T) {
	srcDir, err := os.MkdirTemp(os.Getenv("HOME"), "asb-kube-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(srcDir) })
	src := filepath.Join(srcDir, "kind.yaml")
	if err := os.WriteFile(src, []byte("apiVersion: v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := openAppleConfig + "mounts = [{ src = " + strconv.Quote(src) + ", dst = \"~/.kube/config\", ro = true }]\n"
	e := newAppleProjectAt(t, mustHomeDir(t), cfg)
	home := os.Getenv("HOME")
	if got := e.mustRun(e.root, "", "--", "cat", home+"/.kube/config"); got != "apiVersion: v1\n" {
		t.Fatalf("read-only overlay = %q", got)
	}
	if r := e.run(e.root, "", "--", "mv", home+"/.kube", home+"/.kube2"); r.code == 0 {
		t.Errorf("renaming the overlay parent succeeded: %q %q", r.stdout, r.stderr)
	}
	if r := e.run(e.root, "", "--", "sh", "-c", "echo evil > ~/.kube/config"); r.code == 0 {
		t.Error("writing the read-only overlay succeeded")
	}
	if got := e.mustRun(e.root, "", "--", "cat", home+"/.kube/config"); got != "apiVersion: v1\n" {
		t.Errorf("overlay content changed: %q", got)
	}
}

// A session-planted symlink inside an outer writable config directory mount
// must not redirect a nested config directory mount target onto a reserved
// guest path.
func TestAppleNestedConfigMountSymlinkTargetRefused(t *testing.T) {
	base, err := os.MkdirTemp(os.Getenv("HOME"), "asb-nest-")
	if err != nil {
		t.Fatal(err)
	}
	if base, err = filepath.EvalSymlinks(base); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	data := filepath.Join(base, "data")
	payload := filepath.Join(base, "payload")
	for _, d := range []string{data, payload} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(payload, "marker"), []byte("ok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := openAppleConfig + "mounts = [{ src = " + strconv.Quote(data) + ", dst = \"~/data\" }, " +
		"{ src = " + strconv.Quote(payload) + ", dst = \"~/data/tools/bin\" }]\n"
	e := newAppleProjectAt(t, mustHomeDir(t), cfg)
	e.mustRun(e.root, "", "--", "true")
	// The session writes through the outer rw mount, replacing the existing
	// tools directory (created for the inner mount target) with a symlink in
	// the host directory used as the nested mount's target parent.
	e.mustRun(e.root, "", "--", "sh", "-c",
		"mv ~/data/tools ~/data/tools.old && ln -s /opt/agent-sandbox ~/data/tools")
	e.mustRun(e.root, "", "stop")
	r := e.run(e.root, "", "--", "true")
	if r.code == 0 {
		t.Fatalf("sandbox started with a symlinked nested config mount parent: %q", r.stderr)
	}
	if !strings.Contains(strings.ToLower(r.stderr), "symlink") {
		t.Errorf("refusal does not mention the symlink: %q", r.stderr)
	}
}

// On a case-sensitive APFS volume with the opt-in enabled, distinct-case
// siblings (.ENVRC beside .envrc, .GIT beside .git) are reported instead of
// being treated as aliases, and clean-session baseline tracking works.
func TestAppleCaseSensitiveOptInFoldedSiblings(t *testing.T) {
	e := caseSensitiveProjectWithConfig(t, openAppleConfig)
	envrc := filepath.Join(e.root, ".envrc")
	if err := os.WriteFile(envrc, []byte("export A=1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	e.mustRun(e.root, "", "--", "sh", "-c",
		"echo 'export A=evil' > .ENVRC && mkdir -p .GIT && printf '[core]\n\tfsmonitor = x\n' > .GIT/config")
	findings, err := os.ReadFile(e.findingsPath())
	if err != nil {
		t.Fatalf("findings not written: %v", err)
	}
	text := string(findings)
	for _, want := range []string{filepath.Join(e.root, ".ENVRC"), filepath.Join(e.root, ".GIT"), "deny-list path not protected", "nested .git"} {
		if !strings.Contains(text, want) {
			t.Errorf("findings lack %q:\n%s", want, text)
		}
	}
	if b, _ := os.ReadFile(envrc); string(b) != "export A=1\n" {
		t.Errorf(".envrc changed through distinct-case sibling: %q", b)
	}
	// Removing the planted siblings and accepting the findings gives a clean
	// session; its baseline still detects a later change on this volume.
	if err := os.RemoveAll(filepath.Join(e.root, ".ENVRC")); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(e.root, ".GIT")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(e.findingsPath()); err != nil {
		t.Fatal(err)
	}
	r := e.run(e.root, "", "--", "true")
	if r.code != 0 || strings.Contains(r.stderr, "WARNING") {
		t.Fatalf("clean session after accepting findings: exit %d, stderr %q", r.code, r.stderr)
	}
	if err := os.WriteFile(envrc, []byte("export A=2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r = e.run(e.root, "", "--", "true")
	if r.code != 0 || !strings.Contains(r.stderr, "changed since the last clean session") || !strings.Contains(r.stderr, envrc) {
		t.Errorf("baseline change on case-sensitive volume not reported: exit %d, stderr %q", r.code, r.stderr)
	}
}

// A file mount destination under the home volume that a session replaced
// with a symlink is refused on the next start instead of following the link,
// and the host target is left untouched.
func TestAppleSymlinkedFileMountDestinationRefused(t *testing.T) {
	srcDir, err := os.MkdirTemp(os.Getenv("HOME"), "asb-file-target-")
	if err != nil {
		t.Fatal(err)
	}
	if srcDir, err = filepath.EvalSymlinks(srcDir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(srcDir) })
	src := filepath.Join(srcDir, "kind.yaml")
	if err := os.WriteFile(src, []byte("apiVersion: v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(srcDir, "victim")
	if err := os.WriteFile(victim, []byte("safe\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e := newAppleProjectAt(t, mustHomeDir(t), openAppleConfig)
	// First session plants a symlink at the configured destination path.
	e.mustRun(e.root, "", "--", "sh", "-c",
		"mkdir -p ~/.kube && ln -s "+strconv.Quote(victim)+" ~/.kube/config")
	e.mustRun(e.root, "", "stop")
	cfg := openAppleConfig + "mounts = [{ src = " + strconv.Quote(src) + ", dst = \"~/.kube/config\", ro = true }]\n"
	if err := os.WriteFile(filepath.Join(e.cfgHome, "agent-sandbox", "config.toml"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	r := e.run(e.root, "", "--", "true")
	if r.code == 0 {
		t.Fatalf("sandbox started with a symlinked file mount destination: %q", r.stderr)
	}
	if !strings.Contains(strings.ToLower(r.stderr), "symlink") {
		t.Errorf("refusal does not mention the symlink: %q", r.stderr)
	}
	if b, err := os.ReadFile(victim); err != nil || string(b) != "safe\n" {
		t.Errorf("host symlink target changed: %q, %v", b, err)
	}
	if cs := e.containers(); len(cs) != 0 {
		t.Errorf("failed container left behind: %+v", cs)
	}
}

// The public CLI recovers unreadable, symlinked and staging host-volume
// state on the next start (ResetIncomplete/CleanStaging paths).
func TestAppleHostVolumeRecoveryThroughCLI(t *testing.T) {
	e := newAppleProjectAt(t, mustHomeDir(t), openAppleConfig+"caches = [\"go\"]\n")
	e.mustRun(e.root, "", "--", "true")
	e.mustRun(e.root, "", "stop")
	projectDir := filepath.Join(volstore.Root(e.dataHome), e.id)
	homeDir := filepath.Join(projectDir, "home")
	modDir := filepath.Join(projectDir, "go-mod")
	buildDir := filepath.Join(projectDir, "go-build")
	for _, d := range []string{homeDir, modDir, buildDir} {
		if fi, err := os.Lstat(d); err != nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
			t.Fatalf("expected complete host volume dir %s: %v, %v", d, fi, err)
		}
	}
	outside, err := os.MkdirTemp(os.Getenv("HOME"), "asb-recover-target-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(outside) })
	keep := filepath.Join(outside, "keep")
	if err := os.WriteFile(keep, []byte("safe\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(outside, "victim")
	if err := os.WriteFile(victim, []byte("victim\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// go-mod: incomplete (ready marker removed) with unreadable nested dirs.
	if err := os.Remove(volstore.ReadyPath(projectDir, "go-mod")); err != nil {
		t.Fatal(err)
	}
	deep := filepath.Join(modDir, "sub", "deep")
	if err := os.MkdirAll(deep, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(deep, "file"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{deep, filepath.Join(modDir, "sub"), modDir} {
		if err := os.Chmod(d, 0); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		for _, d := range []string{modDir, filepath.Join(modDir, "sub"), deep} {
			_ = os.Chmod(d, 0o700)
		}
	})
	// go-build: volume path is a symlink while its ready marker exists.
	if err := os.RemoveAll(buildDir); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, buildDir); err != nil {
		t.Fatal(err)
	}
	// Staging and ready-temp symlinks for go-mod are unlinked themselves.
	tmpLink := filepath.Join(projectDir, ".go-mod.tmp-link")
	readyLink := filepath.Join(projectDir, ".go-mod.ready-link")
	if err := os.Symlink(outside, tmpLink); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, readyLink); err != nil {
		t.Fatal(err)
	}
	e.mustRun(e.root, "", "--", "true")
	for _, d := range []string{modDir, buildDir} {
		if fi, err := os.Lstat(d); err != nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
			t.Errorf("recovered volume %s is not a real directory: %v, %v", d, fi, err)
		}
	}
	for _, p := range []string{tmpLink, readyLink} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Errorf("staging symlink survived recovery: %s: %v", p, err)
		}
	}
	for _, suffix := range []string{"home", "go-mod", "go-build"} {
		if ok, err := volstore.Complete(projectDir, suffix); err != nil || !ok {
			t.Errorf("volume %s after recovery Complete = %v, %v", suffix, ok, err)
		}
	}
	if b, err := os.ReadFile(keep); err != nil || string(b) != "safe\n" {
		t.Errorf("symlink target directory content changed: %q, %v", b, err)
	}
	if b, err := os.ReadFile(victim); err != nil || string(b) != "victim\n" {
		t.Errorf("symlink target file changed: %q, %v", b, err)
	}
}

// The public `prune volumes` CLI removes complete, unreadable and symlinked
// host-volume state without following or deleting symlink targets.
func TestAppleHostVolumePruneThroughCLI(t *testing.T) {
	e := newAppleProjectAt(t, mustHomeDir(t), openAppleConfig+"caches = [\"go\"]\n")
	e.mustRun(e.root, "", "--", "true")
	e.mustRun(e.root, "", "stop")
	projectDir := filepath.Join(volstore.Root(e.dataHome), e.id)
	homeDir := filepath.Join(projectDir, "home")
	modDir := filepath.Join(projectDir, "go-mod")
	outside, err := os.MkdirTemp(os.Getenv("HOME"), "asb-prune-target-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(outside) })
	keep := filepath.Join(outside, "keep")
	if err := os.WriteFile(keep, []byte("safe\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(outside, "victim")
	if err := os.WriteFile(victim, []byte("victim\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Complete home volume with unreadable session-created directories.
	deep := filepath.Join(homeDir, "sub", "deep")
	if err := os.MkdirAll(deep, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(deep, "file"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{deep, filepath.Join(homeDir, "sub"), homeDir} {
		if err := os.Chmod(d, 0); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		for _, d := range []string{homeDir, filepath.Join(homeDir, "sub"), deep} {
			_ = os.Chmod(d, 0o700)
		}
	})
	// go-mod: symlinked volume dir at its exact expected path.
	if err := os.RemoveAll(modDir); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, modDir); err != nil {
		t.Fatal(err)
	}
	// Stale staging dir with unreadable nested dirs and a ready-temp symlink.
	stale := filepath.Join(projectDir, ".go-build.tmp-stale")
	staleDeep := filepath.Join(stale, "sub", "deep")
	if err := os.MkdirAll(staleDeep, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(staleDeep, "file"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{staleDeep, filepath.Join(stale, "sub")} {
		if err := os.Chmod(d, 0); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		for _, d := range []string{filepath.Join(stale, "sub"), staleDeep} {
			_ = os.Chmod(d, 0o700)
		}
	})
	readyLink := filepath.Join(projectDir, ".go-build.ready-link")
	if err := os.Symlink(victim, readyLink); err != nil {
		t.Fatal(err)
	}
	r := e.run(e.root, "", "prune", "volumes", "-y")
	if r.code != 0 {
		t.Fatalf("prune volumes: exit %d\nstdout: %s\nstderr: %s", r.code, r.stdout, r.stderr)
	}
	if !strings.Contains(r.stdout, "removed volume") {
		t.Errorf("prune volumes output lacks removals:\n%s", r.stdout)
	}
	for _, p := range []string{homeDir, modDir, stale, readyLink} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Errorf("host volume state survived prune: %s: %v", p, err)
		}
	}
	if b, err := os.ReadFile(keep); err != nil || string(b) != "safe\n" {
		t.Errorf("symlink target directory content changed: %q, %v", b, err)
	}
	if b, err := os.ReadFile(victim); err != nil || string(b) != "victim\n" {
		t.Errorf("symlink target file changed: %q, %v", b, err)
	}
}

// Host-volume cleanup on macOS repairs every unreadable session-created
// directory mode and unlinks symlinks without following them.
func TestAppleHostVolumeCleanupModesAndSymlinks(t *testing.T) {
	for _, mode := range []os.FileMode{0o000, 0o100, 0o111, 0o444, 0o555, 0o755} {
		t.Run(mode.String(), func(t *testing.T) {
			base, err := os.MkdirTemp(os.Getenv("HOME"), "asb-chmod-")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(base) })
			node := filepath.Join(base, "node")
			nested := filepath.Join(node, "sub", "deep")
			if err := os.MkdirAll(nested, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(nested, "file"), []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
			for _, d := range []string{nested, filepath.Join(node, "sub"), node} {
				if err := os.Chmod(d, mode); err != nil {
					t.Fatal(err)
				}
			}
			t.Cleanup(func() {
				for _, d := range []string{node, filepath.Join(node, "sub"), nested} {
					_ = os.Chmod(d, 0o700)
				}
			})
			if err := volstore.RemoveTree(node); err != nil {
				t.Fatalf("RemoveTree(%v): %v", mode, err)
			}
			if _, err := os.Lstat(node); !os.IsNotExist(err) {
				t.Errorf("tree with mode %v survived: %v", mode, err)
			}
		})
	}
	base, err := os.MkdirTemp(os.Getenv("HOME"), "asb-chmod-link-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	outside := filepath.Join(base, "outside")
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(outside, "keep")
	if err := os.WriteFile(victim, []byte("safe\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	node := filepath.Join(base, "node")
	if err := os.MkdirAll(node, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(node, "link-dir")); err != nil {
		t.Fatal(err)
	}
	if err := volstore.RemoveTree(node); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(victim); err != nil || string(b) != "safe\n" {
		t.Errorf("symlink target changed: %q, %v", b, err)
	}
}
