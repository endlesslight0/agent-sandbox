package secrets

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"k8c.io/agent-sandbox/internal/paths"
)

type fakeKeychain struct {
	calls  [][]string
	stdin  [][]byte
	value  string
	err    error
	dump   []byte
	delete error
}

func (f *fakeKeychain) Output(_ context.Context, name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, append([]string{name}, args...))
	if len(args) == 0 {
		return nil, errors.New("no args")
	}
	switch args[0] {
	case "find-generic-password":
		if f.err != nil {
			return nil, f.err
		}
		return []byte(f.value + "\n"), nil
	case "delete-generic-password":
		return nil, f.delete
	case "dump-keychain":
		return f.dump, nil
	}
	return nil, nil
}

func (f *fakeKeychain) Input(_ context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, append([]string{name}, args...))
	f.stdin = append(f.stdin, stdin)
	return nil, nil
}

func TestKeychainSetSendsValueTwiceAndHidesIt(t *testing.T) {
	f := &fakeKeychain{value: "sekret-value"}
	s := NewKeychainStore(f, defaultKeychainService)
	if err := s.Set(context.Background(), "A", "sekret-value"); err != nil {
		t.Fatal(err)
	}
	if len(f.stdin) != 1 || string(f.stdin[0]) != "sekret-value\nsekret-value\n" {
		t.Errorf("stdin = %q", f.stdin)
	}
	for _, call := range f.calls {
		for _, arg := range call {
			if strings.Contains(arg, "sekret-value") {
				t.Error("value in argv")
			}
		}
	}
	seenAdd, seenFind := false, false
	for _, call := range f.calls {
		if len(call) > 1 && call[1] == "add-generic-password" {
			seenAdd = true
		}
		if len(call) > 1 && call[1] == "find-generic-password" {
			seenFind = true
		}
	}
	if !seenAdd || !seenFind {
		t.Errorf("calls = %q", f.calls)
	}
}

func TestKeychainSetMismatchRemovesItemAndReports(t *testing.T) {
	f := &fakeKeychain{value: "different"}
	s := NewKeychainStore(f, defaultKeychainService)
	err := s.Set(context.Background(), "A", "sekret-value")
	if err == nil || !strings.Contains(err.Error(), "incorrectly") || !strings.Contains(err.Error(), "setup") {
		t.Fatalf("err = %v", err)
	}
	if strings.Contains(err.Error(), "sekret-value") {
		t.Error("error contains the value")
	}
	deleted := false
	for _, call := range f.calls {
		if len(call) > 1 && call[1] == "delete-generic-password" {
			deleted = true
		}
	}
	if !deleted {
		t.Errorf("mismatch kept the corrupt item: %q", f.calls)
	}
}

func TestKeychainGetTrimsOneNewline(t *testing.T) {
	for in, want := range map[string]string{
		"v\n":   "v",
		"v\n\n": "v\n",
		"v":     "v",
	} {
		f := &fakeKeychain{value: strings.TrimSuffix(in, "\n")}
		// Output adds one newline after value; emulate the raw output directly.
		f.value = strings.TrimSuffix(in, "\n")
		s := NewKeychainStore(f, defaultKeychainService)
		got, err := s.Get(context.Background(), "A")
		if err != nil && in == "v" {
			continue
		}
		if err == nil && got != want {
			t.Errorf("Get(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestKeychainRemoveNotFoundIsSuccess(t *testing.T) {
	f := &fakeKeychain{delete: &CommandError{Err: errors.New("exit 44"), Stderr: "The specified item could not be found in the keychain."}}
	if err := NewKeychainStore(f, defaultKeychainService).Remove(context.Background(), "A"); err != nil {
		t.Errorf("Remove = %v", err)
	}
}

func TestKeychainDumpParsing(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "dump-keychain.txt"))
	if err != nil {
		t.Fatal(err)
	}
	got := parseKeychainDump(b, defaultKeychainService)
	if strings.Join(got, ",") != "CLAUDE_CODE_OAUTH_TOKEN,OPENCODE_API_KEY" {
		t.Errorf("keys = %q", got)
	}
}

type mapStore struct{ m map[string]string }

func (s mapStore) Name() string { return "map" }
func (s mapStore) Keys(context.Context) ([]string, error) {
	var keys []string
	for k := range s.m {
		keys = append(keys, k)
	}
	return keys, nil
}
func (s mapStore) Get(_ context.Context, name string) (string, error) {
	v, ok := s.m[name]
	if !ok {
		return "", errors.New("missing")
	}
	return v, nil
}
func (s mapStore) Set(context.Context, string, string) error { return nil }
func (s mapStore) Remove(context.Context, string) error      { return nil }

func TestWriteEnvFile(t *testing.T) {
	dst := filepath.Join(t.TempDir(), "session.env")
	store := mapStore{m: map[string]string{"A": "1", "B": "2"}}
	if err := WriteEnvFile(context.Background(), store, dst); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "A=1\n") || !strings.Contains(string(b), "B=2\n") {
		t.Errorf("env = %q", b)
	}
	fi, _ := os.Stat(dst)
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("mode = %04o", fi.Mode().Perm())
	}
	if err := WriteEnvFile(context.Background(), store, dst, "A"); err != nil {
		t.Fatal(err)
	}
	b, _ = os.ReadFile(dst)
	if string(b) != "A=1\n" {
		t.Errorf("only-key env = %q", b)
	}
}

func TestWriteEnvFileNamesMissingKey(t *testing.T) {
	store := mapStore{m: map[string]string{"A": ""}}
	err := WriteEnvFile(context.Background(), store, filepath.Join(t.TempDir(), "env"))
	var ke *KeyError
	if !errors.As(err, &ke) || ke.Name != "A" {
		t.Errorf("err = %v", err)
	}
}

func TestFileStoreValidateAndDeleteIfEmpty(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secrets.env")
	store := FileStore{Path: path}
	if err := store.Set(context.Background(), "A", "1"); err != nil {
		t.Fatal(err)
	}
	if err := store.Validate(); err != nil {
		t.Errorf("Validate = %v", err)
	}
	if err := store.DeleteIfEmpty(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Error("DeleteIfEmpty removed a non-empty file")
	}
	if err := store.Remove(context.Background(), "A"); err != nil {
		t.Fatal(err)
	}
	if err := store.DeleteIfEmpty(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Error("DeleteIfEmpty kept an empty file")
	}
}

func TestKeychainSetPromptAddsNoTrustedApps(t *testing.T) {
	f := &fakeKeychain{value: "v"}
	s := NewKeychainStore(f, defaultKeychainService, true)
	if err := s.Set(context.Background(), "A", "v"); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, call := range f.calls {
		for i, arg := range call {
			if arg == "-T" && i+1 < len(call) && call[i+1] == "" {
				found = true
			}
		}
	}
	if !found {
		t.Errorf("prompt store did not pass -T \"\": %q", f.calls)
	}
	deleted := false
	for _, call := range f.calls {
		if len(call) > 1 && call[1] == "delete-generic-password" {
			deleted = true
		}
	}
	if !deleted {
		t.Errorf("prompt store did not delete before re-adding: %q", f.calls)
	}
}

func TestOpenSelectsStore(t *testing.T) {
	if s, err := Open("file", "/x", "", nil, false); err != nil || s.Name() != "file" {
		t.Errorf("file = %v, %v", s, err)
	}
	if s, err := Open("keychain", "/x", "agent-sandbox-test", &fakeKeychain{}, true); runtime.GOOS == "darwin" {
		if err != nil || s.Name() != "keychain" {
			t.Errorf("keychain = %v, %v", s, err)
		}
	} else if err == nil {
		t.Error("keychain accepted off macOS")
	}
	if _, err := Open("bogus", "/x", "", nil, false); err == nil {
		t.Error("accepted an unknown store")
	}
}

func TestWriteEnvFileNamesUnreadableKey(t *testing.T) {
	store := mapStore{m: map[string]string{}}
	err := WriteEnvFile(context.Background(), store, filepath.Join(t.TempDir(), "env"), "A")
	var ke *KeyError
	if !errors.As(err, &ke) || ke.Name != "A" {
		t.Errorf("err = %v", err)
	}
}

func TestServiceFor(t *testing.T) {
	home := t.TempDir()
	def := ServiceFor(paths.Paths{Home: home, ConfigDir: filepath.Join(home, ".config", "agent-sandbox")})
	if def != "agent-sandbox" {
		t.Errorf("default = %q", def)
	}
	other := ServiceFor(paths.Paths{Home: home, ConfigDir: filepath.Join(home, "tmp-config")})
	if !strings.HasPrefix(other, "agent-sandbox.") || len(other) != len("agent-sandbox.")+12 {
		t.Errorf("isolated = %q", other)
	}
	if again := ServiceFor(paths.Paths{Home: home, ConfigDir: filepath.Join(home, "tmp-config")}); again != other {
		t.Errorf("unstable: %q != %q", other, again)
	}
}

func TestKeychainRejectsBadNames(t *testing.T) {
	f := &fakeKeychain{value: "v"}
	s := NewKeychainStore(f, "agent-sandbox-test")
	for _, op := range []func() error{
		func() error { return s.Set(context.Background(), "BAD:NAME", "v") },
		func() error { _, err := s.Get(context.Background(), " BAD"); return err },
		func() error { return s.Remove(context.Background(), "BAD=NAME") },
	} {
		if err := op(); err == nil {
			t.Error("accepted a bad key name")
		}
	}
	if len(f.calls) != 0 {
		t.Errorf("bad names reached the runner: %q", f.calls)
	}
}

// The same config directory reached through a symlinked spelling selects the
// same Keychain service: run canonicalizes its paths, setup and doctor do not.
func TestServiceForCanonicalSpellings(t *testing.T) {
	base := t.TempDir()
	home := filepath.Join(base, "home")
	if err := os.MkdirAll(filepath.Join(home, ".config", "agent-sandbox"), 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(home, link); err != nil {
		t.Fatal(err)
	}
	a := ServiceFor(paths.Paths{Home: home, ConfigDir: filepath.Join(home, ".config", "agent-sandbox")})
	b := ServiceFor(paths.Paths{Home: link, ConfigDir: filepath.Join(link, ".config", "agent-sandbox")})
	if a != b {
		t.Errorf("service depends on the spelling: %q != %q", a, b)
	}
}

// Reserved and invalid names are refused as in secrets.env (spec 3.2): never
// silently dropped, so the user learns why a key is missing. The error names
// the item and how to delete it, never a value.
func TestKeychainKeysRefusesReservedAndInvalidNames(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "dump-keychain.txt"))
	if err != nil {
		t.Fatal(err)
	}
	for bad, want := range map[string]string{"HOME": "reserved", "BAD:NAME": "BAD:NAME"} {
		dump := bytes.ReplaceAll(b, []byte("OPENCODE_API_KEY"), []byte(bad))
		keys, err := NewKeychainStore(&fakeKeychain{dump: dump}, defaultKeychainService).Keys(context.Background())
		if err == nil || keys != nil {
			t.Errorf("%s: keys = %q, %v; want a refusal", bad, keys, err)
			continue
		}
		for _, w := range []string{bad, want, "security delete-generic-password -s " + defaultKeychainService} {
			if !strings.Contains(err.Error(), w) {
				t.Errorf("%s: error %q lacks %q", bad, err, w)
			}
		}
	}
}

// The Keychain store is macOS only.
func TestOpenRefusesKeychainOffDarwin(t *testing.T) {
	if runtime.GOOS == "darwin" {
		t.Skip("the keychain is available here")
	}
	if _, err := Open("keychain", "", "", nil, false); err == nil {
		t.Error("keychain accepted off macOS")
	}
}

// An empty item is an empty value, as in secrets.env; a missing one is an
// error (spec 13.3).
func TestKeychainGetEmptyItem(t *testing.T) {
	s := NewKeychainStore(&fakeKeychain{value: ""}, defaultKeychainService)
	if v, err := s.Get(context.Background(), "A"); err != nil || v != "" {
		t.Errorf("Get(empty item) = %q, %v", v, err)
	}
	s = NewKeychainStore(&fakeKeychain{err: errors.New("The specified item could not be found in the keychain.")}, defaultKeychainService)
	if _, err := s.Get(context.Background(), "A"); err == nil {
		t.Error("Get(missing item) succeeded")
	}
}
