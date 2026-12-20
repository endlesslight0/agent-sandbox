package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"k8c.io/agent-sandbox/internal/secrets"
)

type fakeSecretRunner struct {
	finds  int
	values map[string]string
}

func (f *fakeSecretRunner) Output(_ context.Context, _ string, args ...string) ([]byte, error) {
	if len(args) > 0 && args[0] == "find-generic-password" {
		f.finds++
		for i, a := range args {
			if a == "-a" && i+1 < len(args) {
				v, ok := f.values[args[i+1]]
				if !ok {
					return nil, errors.New("security: The specified item could not be found in the keychain.")
				}
				return []byte(v + "\n"), nil
			}
		}
	}
	return nil, errors.New("unexpected command")
}

func (f *fakeSecretRunner) Input(context.Context, []byte, string, ...string) ([]byte, error) {
	return nil, errors.New("unexpected input")
}

func TestReadStoreEnvReadsEachKeyOnce(t *testing.T) {
	runner := &fakeSecretRunner{values: map[string]string{"A": "one", "B": "two"}}
	store := secrets.NewKeychainStore(runner, "agent-sandbox-test")
	env, names, err := readStoreEnv(context.Background(), store, []string{"A", "B"})
	if err != nil {
		t.Fatal(err)
	}
	if runner.finds != 2 {
		t.Errorf("find calls = %d, want 2", runner.finds)
	}
	if strings.Join(names, ",") != "A,B" || strings.Join(env, ",") != "A=one,B=two" {
		t.Errorf("env = %q names = %q", env, names)
	}
}

// An empty Keychain item passes through as an empty value, like an empty
// secrets.env value and Linux's --env-file: the stores agree.
func TestReadStoreEnvPassesAnEmptyKeychainItem(t *testing.T) {
	runner := &fakeSecretRunner{values: map[string]string{"A": ""}}
	store := secrets.NewKeychainStore(runner, "agent-sandbox-test")
	env, names, err := readStoreEnv(context.Background(), store, []string{"A"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(env, ",") != "A=" || strings.Join(names, ",") != "A" {
		t.Errorf("env = %q names = %q", env, names)
	}
	dir := t.TempDir()
	file := filepath.Join(dir, "secrets.env")
	if err := os.WriteFile(file, []byte("A=\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fileEnv, _, err := readStoreEnv(context.Background(), secrets.FileStore{Path: file}, []string{"A"})
	if err != nil || strings.Join(fileEnv, ",") != strings.Join(env, ",") {
		t.Errorf("file store env = %q, %v; keychain env = %q", fileEnv, err, env)
	}
}

func TestReadStoreEnvNamesMissingKey(t *testing.T) {
	runner := &fakeSecretRunner{values: map[string]string{}}
	store := secrets.NewKeychainStore(runner, "agent-sandbox-test")
	_, _, err := readStoreEnv(context.Background(), store, []string{"A"})
	if err == nil || !strings.Contains(err.Error(), "A") || !strings.Contains(err.Error(), "setup") {
		t.Errorf("err = %v", err)
	}
}

func TestReadStoreEnvShowsWhyAFileCannotBeRead(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real.env")
	if err := os.WriteFile(real, []byte("A=secret-value-123\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "secrets.env")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	_, _, err := readStoreEnv(context.Background(), secrets.FileStore{Path: link}, []string{"A"})
	if err == nil {
		t.Fatal("a symlinked secrets file was read")
	}
	msg := err.Error()
	if !strings.Contains(msg, "A") || !strings.Contains(msg, "is a symlink") {
		t.Errorf("err = %q, want the key and the reason", msg)
	}
	if strings.Contains(msg, "secret-value-123") {
		t.Error("the error contains the value")
	}
}

func TestSessionSecretsLinuxDoesNotReadValues(t *testing.T) {
	runner := &fakeSecretRunner{values: map[string]string{"A": "one"}}
	store := secrets.NewKeychainStore(runner, "agent-sandbox-test")
	env, names, err := sessionSecrets("linux", context.Background(), store, []string{"A"})
	if err != nil || env != nil || names != nil {
		t.Errorf("linux session secrets = %q %q %v", env, names, err)
	}
	if runner.finds != 0 {
		t.Errorf("linux read %d keys", runner.finds)
	}
}
