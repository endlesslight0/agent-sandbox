package credstore

import (
	"context"
	"errors"
	"io/fs"
	"strings"
	"testing"
	"time"

	"k8c.io/agent-sandbox/internal/credstore/credstoretest"

	"github.com/google/go-cmp/cmp"
	"github.com/zalando/go-keyring"
)

func TestSetGetRoundTrip(t *testing.T) {
	s := &Store{B: &credstoretest.Mem{}}
	ctx := context.Background()
	env := map[string]string{"ANTHROPIC_API_KEY": "sk-ant 'x' \"y\" $z\n#=", "OPENAI_API_KEY": "sk-o"}
	if err := s.Set(ctx, "claude", env); err != nil {
		t.Fatal(err)
	}
	got, err := s.Get(ctx, "claude")
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(env, got); diff != "" {
		t.Errorf("round trip (-want +got):\n%s", diff)
	}
}

func TestSetVerifiesReadBack(t *testing.T) {
	b := &credstoretest.Mem{Mangle: func(s string) string { return strings.Replace(s, "sk-a", "sk-b", 1) }}
	s := &Store{B: b}
	err := s.Set(context.Background(), "claude", map[string]string{"ANTHROPIC_API_KEY": "sk-a"})
	if err == nil || !strings.Contains(err.Error(), "verifying") {
		t.Fatalf("Set = %v, want a verification error", err)
	}
	if strings.Contains(err.Error(), "sk-") {
		t.Errorf("error leaks a value: %v", err)
	}
}

func TestSetTooLarge(t *testing.T) {
	s := &Store{B: &credstoretest.Mem{}}
	err := s.Set(context.Background(), "big", map[string]string{"K": strings.Repeat("x", MaxSize)})
	if err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("Set = %v, want too large", err)
	}
	s = &Store{B: &credstoretest.Mem{SetErr: keyring.ErrSetDataTooBig}}
	err = s.Set(context.Background(), "big", map[string]string{"K": "v"})
	if err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("Set = %v, want too large from the backend", err)
	}
}

func TestNotFound(t *testing.T) {
	s := &Store{B: &credstoretest.Mem{}}
	ctx := context.Background()
	if _, err := s.Get(ctx, "nope"); !errors.Is(err, ErrNotFound) || !strings.Contains(err.Error(), "agent-sandbox login nope") {
		t.Errorf("Get = %v, want ErrNotFound with a login hint", err)
	}
	if err := s.Remove(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("Remove = %v, want ErrNotFound", err)
	}
	ok, keys, err := s.Exists(ctx, "nope")
	if ok || keys != nil || err != nil {
		t.Errorf("Exists = %v, %v, %v", ok, keys, err)
	}
}

func TestRemove(t *testing.T) {
	s := &Store{B: &credstoretest.Mem{}}
	ctx := context.Background()
	if err := s.Set(ctx, "a", map[string]string{"K": "v"}); err != nil {
		t.Fatal(err)
	}
	if err := s.Remove(ctx, "a"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(ctx, "a"); !errors.Is(err, ErrNotFound) {
		t.Errorf("Get after Remove = %v", err)
	}
}

func TestListNamesOnly(t *testing.T) {
	b := &credstoretest.Mem{}
	s := &Store{B: b}
	ctx := context.Background()
	for name, env := range map[string]map[string]string{
		"opencode": {"OPENAI_API_KEY": "secret-1", "OPENCODE_API_KEY": "secret-2"},
		"claude":   {"CLAUDE_CODE_OAUTH_TOKEN": "secret-3"},
	} {
		if err := s.Set(ctx, name, env); err != nil {
			t.Fatal(err)
		}
	}
	// Foreign items under the service: an invalid name is skipped, an
	// invalid record is listed as such.
	_ = b.Set(Service, "Not A Profile", "x")
	_ = b.Set(Service, "broken", "secret-4 not json")
	got, err := s.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := []Entry{
		{Name: "broken", Invalid: true},
		{Name: "claude", Keys: []string{"CLAUDE_CODE_OAUTH_TOKEN"}},
		{Name: "opencode", Keys: []string{"OPENAI_API_KEY", "OPENCODE_API_KEY"}},
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("List (-want +got):\n%s", diff)
	}
	if _, err := s.Get(ctx, "broken"); !errors.Is(err, ErrInvalid) || strings.Contains(err.Error(), "secret-4") {
		t.Errorf("Get broken = %v, want ErrInvalid without the value", err)
	}
}

func TestTimeoutAndCancel(t *testing.T) {
	block := make(chan struct{})
	defer close(block)
	s := &Store{B: &credstoretest.Mem{Block: block}, Timeout: 20 * time.Millisecond}
	if _, err := s.Get(context.Background(), "a"); err == nil || !strings.Contains(err.Error(), "did not answer") {
		t.Errorf("Get = %v, want a timeout", err)
	}
	s.Timeout = time.Hour
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.Get(ctx, "a"); !errors.Is(err, context.Canceled) {
		t.Errorf("Get = %v, want context.Canceled", err)
	}
}

func TestBackendErrorHint(t *testing.T) {
	s := &Store{B: &credstoretest.Mem{SetErr: errors.New("dbus: boom")}, Hint: "start gnome-keyring"}
	err := s.Set(context.Background(), "a", map[string]string{"K": "v"})
	if err == nil || !strings.Contains(err.Error(), "dbus: boom") || !strings.Contains(err.Error(), "start gnome-keyring") {
		t.Errorf("Set = %v", err)
	}
}

func TestValidate(t *testing.T) {
	for _, tc := range []struct {
		env  map[string]string
		want string
	}{
		{nil, "at least one"},
		{map[string]string{"1X": "v"}, "not a valid variable name"},
		{map[string]string{"HOME": "v"}, "reserved"},
		{map[string]string{"HTTPS_PROXY": "v"}, "reserved"},
		{map[string]string{"GIT_CONFIG_COUNT": "v"}, "reserved"},
		{map[string]string{"GOCACHE": "v"}, "reserved"},
		{map[string]string{"K": ""}, "empty value"},
		{map[string]string{"K": "a\x00b"}, "NUL"},
	} {
		err := ValidateEnv(tc.env)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("ValidateEnv(%q) = %v, want %q", tc.env, err, tc.want)
		}
		if err != nil && strings.Contains(err.Error(), "a\x00b") {
			t.Errorf("error leaks a value: %v", err)
		}
	}
	if err := ValidateEnv(map[string]string{"TERM": "x", "K": "multi\nline"}); err != nil {
		t.Errorf("ValidateEnv = %v", err)
	}
	for _, n := range []string{"claude", "a", "work-2"} {
		if err := ValidateName(n); err != nil {
			t.Errorf("ValidateName(%q) = %v", n, err)
		}
	}
	for _, n := range []string{"", "-a", ".index", "A", "a_b", strings.Repeat("a", 32)} {
		if err := ValidateName(n); err == nil {
			t.Errorf("ValidateName(%q) = nil", n)
		}
	}
}

func TestEnviron(t *testing.T) {
	got := Environ(map[string]string{"B": "2", "A": "1=x"})
	if diff := cmp.Diff([]string{"A=1=x", "B=2"}, got); diff != "" {
		t.Error(diff)
	}
}

func TestPresets(t *testing.T) {
	if diff := cmp.Diff([]string{"claude", "opencode"}, PresetNames()); diff != "" {
		t.Error(diff)
	}
	for _, p := range Presets {
		env := map[string]string{}
		for _, v := range p.Vars {
			env[v.Key] = "x"
		}
		if err := ValidateEnv(env); err != nil {
			t.Errorf("preset %s: %v", p.Name, err)
		}
	}
	if _, ok := LookupPreset("nope"); ok {
		t.Error("LookupPreset(nope) found")
	}
}

type fakeInfo struct {
	fs.FileInfo
	mode fs.FileMode
}

func (f fakeInfo) Mode() fs.FileMode { return f.mode }

func TestCheckDBus(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	stat := func(mode fs.FileMode, err error) func(string) (fs.FileInfo, error) {
		return func(p string) (fs.FileInfo, error) {
			if p != "/run/user/1000/bus" {
				t.Errorf("stat(%q)", p)
			}
			return fakeInfo{mode: mode}, err
		}
	}
	noBus := stat(0, fs.ErrNotExist)
	if err := checkDBus(env(map[string]string{"DBUS_SESSION_BUS_ADDRESS": "unix:path=/x"}), nil, 1000); err != nil {
		t.Errorf("with address: %v", err)
	}
	if err := checkDBus(env(nil), stat(fs.ModeSocket, nil), 1000); err != nil {
		t.Errorf("with bus socket: %v", err)
	}
	// autolaunch: makes godbus run dbus-launch unless the socket exists.
	for _, a := range []string{"autolaunch:", "autolaunch:scope=*user"} {
		if err := checkDBus(env(map[string]string{"DBUS_SESSION_BUS_ADDRESS": a}), noBus, 1000); err == nil {
			t.Errorf("%q accepted without a bus socket", a)
		}
		if err := checkDBus(env(map[string]string{"DBUS_SESSION_BUS_ADDRESS": a}), stat(fs.ModeSocket, nil), 1000); err != nil {
			t.Errorf("%q with bus socket: %v", a, err)
		}
	}
	if err := checkDBus(env(nil), stat(0, nil), 1000); err == nil {
		t.Error("regular file accepted as the bus")
	}
	if err := checkDBus(env(map[string]string{"XDG_RUNTIME_DIR": "/run/user/1000"}), noBus, 1000); err == nil || !strings.Contains(err.Error(), "secrets.env") {
		t.Errorf("no bus: %v", err)
	}
}

func TestCheckSecurity(t *testing.T) {
	if err := checkSecurity(func(string) (fs.FileInfo, error) { return fakeInfo{mode: 0o755}, nil }); err != nil {
		t.Error(err)
	}
	if err := checkSecurity(func(string) (fs.FileInfo, error) { return nil, fs.ErrNotExist }); err == nil {
		t.Error("missing security accepted")
	}
}
