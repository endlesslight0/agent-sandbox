package initd

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func fakeProc(t *testing.T, procs map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, stat := range procs {
		if err := os.MkdirAll(filepath.Join(dir, name), 0o755); err != nil {
			t.Fatal(err)
		}
		if stat == "" {
			continue
		}
		if err := os.WriteFile(filepath.Join(dir, name, "stat"), []byte(stat), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestCountSessions(t *testing.T) {
	proc := fakeProc(t, map[string]string{
		"1":    "1 (agent-sandbox) S 0 1 1",
		"23":   "23 (bash) S 0 23 23",
		"45":   "45 (weird) name)) R 23 45 23",
		"67":   "67 (defunct) Z 23 67 23",
		"89":   "89 (proxy) S 1 89 89",
		"91":   "", // vanished mid-scan: no stat file
		"self": "",
		"sys":  "",
	})
	n, err := CountSessions(proc, nil)
	if err != nil || n != 3 {
		t.Errorf("CountSessions = %d, %v; want 3 (23, 45, 89)", n, err)
	}
	n, err = CountSessions(proc, func(pid int) bool { return pid == 89 })
	if err != nil || n != 2 {
		t.Errorf("with exclude = %d, %v; want 2", n, err)
	}
	if _, err := CountSessions(filepath.Join(proc, "missing"), nil); err == nil {
		t.Error("expected error for a missing proc dir")
	}
}

func TestIdleTracker(t *testing.T) {
	start := time.Unix(1000, 0)
	tr := idleTracker{timeout: 10 * time.Second, lastActive: start}
	steps := []struct {
		after    time.Duration
		sessions int
		want     bool
	}{
		{5 * time.Second, 0, false},  // idle 5s
		{9 * time.Second, 1, false},  // a session resets the clock
		{15 * time.Second, 0, false}, // idle 6s since the session
		{19 * time.Second, 0, true},  // idle 10s
	}
	for _, s := range steps {
		if got := tr.observe(start.Add(s.after), s.sessions); got != s.want {
			t.Errorf("at +%v with %d sessions: %v, want %v", s.after, s.sessions, got, s.want)
		}
	}
}

func TestIdleTrackerNeverUsed(t *testing.T) {
	start := time.Unix(1000, 0)
	tr := idleTracker{timeout: time.Minute, lastActive: start}
	if !tr.observe(start.Add(time.Minute), 0) {
		t.Error("a sandbox that never had a session must also go idle")
	}
}

func TestValidate(t *testing.T) {
	for _, ok := range []Options{
		{Network: "open", Idle: time.Minute, UID: 1000},
		{Network: "restricted", Idle: time.Minute, UID: 1000, AllowCIDRs: []string{"10.0.0.1", "fd00::/8"}},
		{Network: "restricted", Idle: time.Minute, UID: 1000, HostAddrs: []string{"198.51.100.7/24", "2001:db8::5/64"}},
		{Network: "allowlist", Idle: time.Minute, UID: 1000, AllowDomains: []string{"api.anthropic.com"}},
		{Network: "open", Idle: time.Minute, UID: 1000, Hostname: "asb-my-project"},
		{Network: "restricted", Idle: time.Minute, UID: 1000, LockAncestors: []string{"/home/u/.claude"}},
		{Network: "restricted", Idle: time.Minute, UID: 1000, RoRuntime: []string{"/home/u/src/proj/.claude/hooks"}},
		{Network: "restricted", Profile: "vmnet", Idle: time.Minute, UID: 1000, VmnetGateway: "192.168.65.1"},
		{Network: "open", Idle: time.Minute, UID: 1000, BindFrom: []Bind{{Src: "/run/asb-shares/0/cfg", Dst: "/home/u/.cfg"}}, Detach: []string{"/run/asb-shares/0"}},
	} {
		if err := ok.Validate(); err != nil {
			t.Errorf("valid options %+v: %v", ok, err)
		}
	}
	for name, o := range map[string]Options{
		"bad allow cidr":      {Network: "restricted", Idle: time.Minute, UID: 1000, AllowCIDRs: []string{"10.0.0.0/33"}},
		"bad host addr":       {Network: "restricted", Idle: time.Minute, UID: 1000, HostAddrs: []string{"198.51.100.7"}},
		"proxy uid":           {Network: "allowlist", Idle: time.Minute, UID: ProxyID},
		"unknown network":     {Network: "wide", Idle: time.Minute, UID: 1000},
		"no idle":             {Network: "open", UID: 1000},
		"root uid":            {Network: "open", Idle: time.Minute},
		"nobody uid":          {Network: "open", Idle: time.Minute, UID: NobodyID},
		"hostname space":      {Network: "open", Idle: time.Minute, UID: 1000, Hostname: "asb my"},
		"hostname dot":        {Network: "open", Idle: time.Minute, UID: 1000, Hostname: "asb.example"},
		"hostname long":       {Network: "open", Idle: time.Minute, UID: 1000, Hostname: strings.Repeat("a", 64)},
		"hostname dash":       {Network: "open", Idle: time.Minute, UID: 1000, Hostname: "-asb"},
		"vmnet no gateway":    {Network: "restricted", Profile: "vmnet", Idle: time.Minute, UID: 1000},
		"vmnet bad gateway":   {Network: "restricted", Profile: "vmnet", Idle: time.Minute, UID: 1000, VmnetGateway: "192.168.65.0/24"},
		"vmnet v6 gateway":    {Network: "restricted", Profile: "vmnet", Idle: time.Minute, UID: 1000, VmnetGateway: "fd00::1"},
		"bind-from relative":  {Network: "open", Idle: time.Minute, UID: 1000, BindFrom: []Bind{{Src: "cfg", Dst: "/home/u/.cfg"}}},
		"bind-from no dst":    {Network: "open", Idle: time.Minute, UID: 1000, BindFrom: []Bind{{Src: "/run/asb-files/0/cfg"}}},
		"detach elsewhere":    {Network: "open", Idle: time.Minute, UID: 1000, Detach: []string{"/home/u"}},
		"detach escapes":      {Network: "open", Idle: time.Minute, UID: 1000, Detach: []string{"/run/asb-shares/../../home"}},
		"detach the root":     {Network: "open", Idle: time.Minute, UID: 1000, Detach: []string{"/run/asb-shares"}},
		"gateway on pasta":    {Network: "restricted", Profile: "pasta", Idle: time.Minute, UID: 1000, VmnetGateway: "192.168.65.1"},
		"lock ancestor root":  {Network: "open", Idle: time.Minute, UID: 1000, LockAncestors: []string{"/"}},
		"lock ancestor rel":   {Network: "open", Idle: time.Minute, UID: 1000, LockAncestors: []string{"rel/path"}},
		"lock ancestor clean": {Network: "open", Idle: time.Minute, UID: 1000, LockAncestors: []string{"/home/u/../u/.claude"}},
		"ro runtime root":     {Network: "open", Idle: time.Minute, UID: 1000, RoRuntime: []string{"/"}},
		"ro runtime rel":      {Network: "open", Idle: time.Minute, UID: 1000, RoRuntime: []string{"rel/path"}},
		"ro runtime clean":    {Network: "open", Idle: time.Minute, UID: 1000, RoRuntime: []string{"/home/u/../u/.claude"}},
	} {
		if err := o.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSessionsMain(t *testing.T) {
	proc := fakeProc(t, map[string]string{
		"1":  "1 (agent-sandbox) S 0 1 1",
		"23": "23 (bash) S 0 23 23",
		"67": "67 (defunct) Z 23 67 23",
		"89": "89 (agent-sandbox) S 1 89 89",
		"90": "90 (nobody) S 1 90 90",
	})
	if err := os.WriteFile(filepath.Join(proc, "89", "status"), []byte("Uid:\t65533\t65533\t65533\t65533\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// A process that arrived at nobody is not a session, like podman's
	// SessionCount.
	if err := os.WriteFile(filepath.Join(proc, "90", "status"), []byte("Uid:\t65534\t65534\t65534\t65534\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	// The test's own pid is not in the fake dir; exclude pid 23, the
	// _sessions stand-in, and only the bash session remains.
	if code := sessionsMain(proc, 23, &out); code != 0 || strings.TrimSpace(out.String()) != "0" {
		t.Errorf("sessionsMain(self=23) = %d, %q", code, out.String())
	}
	out.Reset()
	if code := sessionsMain(proc, 99999, &out); code != 0 || strings.TrimSpace(out.String()) != "1" {
		t.Errorf("sessionsMain without self = %d, %q", code, out.String())
	}
	out.Reset()
	if code := SessionsMain(filepath.Join(proc, "missing"), &out); code == 0 {
		t.Errorf("missing proc dir reported success: %q", out.String())
	}
}

func TestParseExit(t *testing.T) {
	for name, tc := range map[string]struct {
		logs string
		code int
		ok   bool
	}{
		"last marker wins":  {"x\n" + FormatExit(0) + "\n" + FormatExit(3) + "\n", 3, true},
		"no trailing nl":    {"rules\n" + FormatExit(7), 7, true},
		"no marker":         {"agent-sandbox _init: network rules:\n", 0, false},
		"empty":             {"", 0, false},
		"not at line start": {"echo " + FormatExit(9) + "\n", 0, false},
		"garbage code":      {ExitMarker + "x\n", 0, false},
	} {
		code, ok := ParseExit([]byte(tc.logs))
		if code != tc.code || ok != tc.ok {
			t.Errorf("%s: ParseExit = %d, %v; want %d, %v", name, code, ok, tc.code, tc.ok)
		}
	}
}

// _init's idle tracker skips the allowlist proxy (its uid) and the
// short-lived nobody-uid probes the wrapper runs (`_ready`, `_sessions`), but
// counts every other process, including one running as nobody: a session is
// any process other than PID 1 and the proxy (spec 4.4).
func TestSessionExcluder(t *testing.T) {
	proc := t.TempDir()
	write := func(pid, uid, cmdline string) {
		dir := filepath.Join(proc, pid)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "stat"), []byte(pid+" (x) S 0 "+pid+" "+pid), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "status"), []byte("Uid:\t"+uid+"\t"+uid+"\t"+uid+"\t"+uid+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if cmdline != "" {
			if err := os.WriteFile(filepath.Join(dir, "cmdline"), []byte(cmdline), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	nobody, proxy := strconv.Itoa(NobodyID), strconv.Itoa(ProxyID)
	write("10", "501", "bash\x00")                                                     // a session
	write("11", nobody, "/opt/agent-sandbox/bin/agent-sandbox\x00_ready\x00")          // Apple ready probe
	write("12", nobody, "/opt/agent-sandbox/bin/agent-sandbox\x00_sessions\x00")       // Apple status probe
	write("13", nobody, "/usr/local/bin/agent-sandbox\x00_ready\x00")                  // podman ready probe
	write("14", proxy, "/usr/local/bin/agent-sandbox\x00_proxy\x00")                   // the proxy
	write("15", nobody, "make\x00-j4\x00")                                             // a job running as nobody
	write("16", nobody, "")                                                            // nobody, cmdline unreadable
	write("17", "501", "/opt/agent-sandbox/bin/agent-sandbox\x00_sessions\x00")        // not nobody
	write("18", nobody, "/opt/agent-sandbox/bin/agent-sandbox\x00_ready\x00extra\x00") // not the probe's argv
	write("19", nobody, "/tmp/agent-sandbox\x00_ready\x00")                            // not the staged binary
	excluded := sessionExcluder(proc)
	var got []int
	for pid := 10; pid <= 19; pid++ {
		if excluded(pid) {
			got = append(got, pid)
		}
	}
	if want := []int{11, 12, 13, 14}; !slices.Equal(got, want) {
		t.Errorf("excluded pids = %v, want %v", got, want)
	}
	if n, err := CountSessions(proc, excluded); err != nil || n != 6 {
		t.Errorf("CountSessions = %d, %v; want 6", n, err)
	}
}
