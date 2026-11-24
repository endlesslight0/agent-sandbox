//go:build integration && darwin

// Integration tests against real Apple container (macOS 26, Apple silicon).
package test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"k8c.io/agent-sandbox/internal/initd"
	"k8c.io/agent-sandbox/internal/project"
	"k8c.io/agent-sandbox/internal/scan"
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
	if out, err := exec.Command("git", "init", "-q", root).CombinedOutput(); err != nil {
		t.Fatalf("git init: %v\n%s", err, out)
	}
	cfgHome := t.TempDir()
	cfgDir := filepath.Join(cfgHome, "agent-sandbox")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "config.toml"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	e := &appleEnv{t: t, root: root, cfgHome: cfgHome, dataHome: t.TempDir(), id: project.ComputeID(root)}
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
		if c.Configuration.Labels["agent-sandbox.project-id"] == e.id {
			_ = exec.Command("container", "delete", "--force", c.ID).Run()
		}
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
		if v.Configuration.Labels["agent-sandbox.project-id"] == e.id {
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
		"id -u; grep NoNewPrivs /proc/self/status; pwd; echo hello > file.txt")
	want := fmt.Sprintf("%d\nNoNewPrivs:\t1\n%s\n", os.Getuid(), e.root)
	if got != want {
		t.Errorf("session output = %q, want %q", got, want)
	}
	if b, err := os.ReadFile(filepath.Join(e.root, "file.txt")); err != nil || string(b) != "hello\n" {
		t.Errorf("project write not visible on the host: %q, %v", b, err)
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
	for _, cmd := range []string{
		"su -s /bin/sh -c 'id -u' root",
		"mount -t tmpfs tmpfs /mnt",
		"kill 1",
	} {
		r := e.run(e.root, "", "--", "sh", "-c", cmd)
		if r.code == 0 {
			t.Errorf("%q succeeded inside the sandbox; stdout %q stderr %q", cmd, r.stdout, r.stderr)
		}
	}
}

func TestAppleNftablesIsImmutable(t *testing.T) {
	e := newAppleProject(t)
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
}

func TestAppleHomeVolumeIsWritable(t *testing.T) {
	e := newAppleProject(t)
	e.mustRun(e.root, "", "--", "sh", "-c", "echo a > ~/marker && cat ~/marker")
	if r := e.run(e.root, "", "--", "sh", "-c", "test -e ~/marker"); r.code != 0 {
		t.Errorf("home volume lost its file: %s", r.stderr)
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
	// .ENVRC does not exist at start: the folded post-session scan reports it.
	e.mustRun(e.root, "", "--", "sh", "-c", "echo x > .ENVRC")
	findings, err := os.ReadFile(filepath.Join(e.dataHome, "state", e.id, "findings"))
	if err != nil || !strings.Contains(string(findings), ".ENVRC") {
		t.Errorf("findings = %q, %v; want .ENVRC", findings, err)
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
	proj := filepath.Join(mnt, "proj")
	if err := os.Mkdir(proj, 0o755); err != nil {
		t.Fatal(err)
	}
	return newAppleProjectAt(t, proj, openAppleConfigNoOptIn)
}

func TestAppleProtectedFilesOnCaseSensitiveVolume(t *testing.T) {
	e := caseSensitiveProject(t)
	// init writes and trusts .agent-sandbox/ (no TTY prompt).
	e.mustRun(e.root, "", "init")
	if err := os.MkdirAll(filepath.Join(e.root, ".claude"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.root, ".claude", "settings.json"), []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{".git/config", ".git/hooks/x", ".claude/settings.json", ".agent-sandbox/config.toml"} {
		r := e.run(e.root, "", "--", "sh", "-c", "echo x >> "+target)
		if r.code == 0 {
			t.Errorf("writing %s succeeded; stdout %q stderr %q", target, r.stdout, r.stderr)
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
	name := fmt.Sprintf("asb-it-peer-%d", time.Now().UnixNano())
	if out, err := exec.Command("container", "run", "-d", "--name", name,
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
				return addr
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("peer %s never answered on %s:8080", name, addr)
	return ""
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

func TestAppleRestrictedNetwork(t *testing.T) {
	cfg := "network = \"restricted\"\nresources = { memory = \"4g\", cpus = 2, pids = 512 }\nallow_case_insensitive_fs = true\n"
	e := newAppleProjectAt(t, mustHomeDir(t), cfg)

	gwPort, closeGW := hostServer(t, "0.0.0.0")
	defer closeGW()
	peer := peerServer(t)

	var lanPort int
	var lanIP string
	var closeLAN func()
	for _, p := range hostAddrs(t) {
		if p.Addr().Is4() && !p.Addr().IsLoopback() && !p.Contains(netip.MustParseAddr("192.168.64.1")) {
			if port, closeFn, err := tryHostServer(p.Addr().String()); err == nil {
				lanPort, lanIP, closeLAN = port, p.Addr().String(), closeFn
				break
			}
		}
	}
	if closeLAN != nil {
		defer closeLAN()
	}

	var ula string
	for _, p := range hostAddrs(t) {
		if p.Addr().Is6() && netip.MustParsePrefix("fc00::/7").Contains(p.Addr()) && !p.Addr().IsLinkLocalUnicast() {
			if port, closeFn, err := tryHostServer("[" + p.Addr().String() + "]"); err == nil {
				ula = fmt.Sprintf("[%s]:%d", p.Addr().String(), port)
				defer closeFn()
				break
			}
		}
	}

	script := curlCode("https", "https://example.com", "-m 15") + "\n" +
		curlProbe("gw", fmt.Sprintf("http://192.168.64.1:%d/", gwPort), "-m 3") + "\n" +
		curlCode("peer", fmt.Sprintf("http://%s:8080/", peer), "-m 5")
	if lanPort != 0 {
		script += "\n" + curlCode("lan", fmt.Sprintf("http://%s:%d/", lanIP, lanPort), "-m 3")
	}
	if ula != "" {
		script += "\n" + curlCode("ula", "http://"+ula+"/", "-m 3", "-g")
	}
	got := e.mustRun(e.root, "", "--", "sh", "-c", script)
	if !strings.HasPrefix(got, "https=200\n") || !strings.Contains(got, "peer=blocked\n") {
		t.Errorf("restricted network:\n%s", got)
	}
	// The gateway is rejected by nftables: curl fails fast with EHOSTUNREACH
	// before vmnet can accept and close the connection. If the reject rule
	// were missing, this would look like open mode (empty reply, rc 52).
	if !strings.Contains(got, "gw_rc=7\n") || strings.Contains(got, "Empty reply") {
		t.Errorf("gateway was not rejected before vmnet accepted it:\n%s", got)
	}
	if lanPort != 0 && !strings.Contains(got, "lan=blocked\n") {
		t.Errorf("LAN address was not blocked:\n%s", got)
	}
	if ula != "" && !strings.Contains(got, "ula=blocked\n") {
		t.Errorf("ULA address was not blocked:\n%s", got)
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
		curlProbe("gw", fmt.Sprintf("http://192.168.64.1:%d/", gwPort), "-m 3")
	got := e.mustRun(e.root, "", "--", "sh", "-c", script)
	if !strings.HasPrefix(got, "https=200\npeer=200\n") {
		t.Errorf("open network:\n%s", got)
	}
	if !strings.Contains(got, "gw_rc=52\n") && !strings.Contains(got, "gw_rc=56\n") {
		t.Errorf("gateway did not show vmnet's accept-then-close in open mode:\n%s", got)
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
