package setup

import (
	"context"
	"os"
	"runtime"
	"strings"
	"testing"

	"k8c.io/agent-sandbox/internal/config"
	"k8c.io/agent-sandbox/internal/secrets"
)

type fakeStore struct {
	name    string
	keys    []string
	values  map[string]string
	sets    int
	removes int
}

func (f *fakeStore) Name() string { return f.name }
func (f *fakeStore) Keys(context.Context) ([]string, error) {
	return append([]string{}, f.keys...), nil
}
func (f *fakeStore) Get(_ context.Context, name string) (string, error) {
	return f.values[name], nil
}
func (f *fakeStore) Set(_ context.Context, name, value string) error {
	f.sets++
	if f.values == nil {
		f.values = map[string]string{}
	}
	f.values[name] = value
	found := false
	for _, k := range f.keys {
		if k == name {
			found = true
		}
	}
	if !found {
		f.keys = append(f.keys, name)
	}
	return nil
}
func (f *fakeStore) Remove(_ context.Context, name string) error {
	f.removes++
	delete(f.values, name)
	var out []string
	for _, k := range f.keys {
		if k != name {
			out = append(out, k)
		}
	}
	f.keys = out
	return nil
}

func TestStoreStepFile(t *testing.T) {
	p := testPaths(t)
	pr := &fakePrompter{choices: []int{1}}
	s := &Summary{}
	store, kind, err := StoreStep(context.Background(), Options{
		Paths: p, Prompter: pr, Summary: s,
	})
	if err != nil {
		t.Fatal(err)
	}
	if kind != "file" || store.Name() != "file" {
		t.Errorf("store = %v %q", store, kind)
	}
	if b, _ := os.ReadFile(p.GlobalConfig()); strings.Contains(string(b), "secrets_store") {
		t.Errorf("file default was written: %s", b)
	}
	if !strings.Contains(s.Render(), "Secrets backend: file") {
		t.Errorf("summary = %s", s.Render())
	}
}

func TestStoreStepKeychainMigratesFileKeys(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("Keychain is macOS only")
	}
	p := testPaths(t)
	file := secrets.FileStore{Path: p.SecretsFile()}
	if err := file.Set(context.Background(), "CLAUDE_CODE_OAUTH_TOKEN", "sk-ant-oat01-old"); err != nil {
		t.Fatal(err)
	}
	if err := file.Set(context.Background(), "OPENCODE_API_KEY", "oc-old-012345678901234567890123456789"); err != nil {
		t.Fatal(err)
	}
	kc := &fakeStore{name: "keychain", values: map[string]string{}}
	pr := &fakePrompter{choices: []int{0}}
	s := &Summary{}
	store, kind, err := StoreStep(context.Background(), Options{
		Paths: p, Prompter: pr, Summary: s,
		Keychain: func(bool) (secrets.Store, error) { return kc, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if kind != "keychain" || store != kc {
		t.Errorf("store = %v %q", store, kind)
	}
	if kc.values["CLAUDE_CODE_OAUTH_TOKEN"] != "sk-ant-oat01-old" || kc.values["OPENCODE_API_KEY"] == "" {
		t.Errorf("migrated values = %v", kc.values)
	}
	keys, _ := secrets.Keys(p.SecretsFile())
	if len(keys) != 0 {
		t.Errorf("file keys left = %q", keys)
	}
	if _, err := os.Stat(p.SecretsFile()); !os.IsNotExist(err) {
		t.Error("empty secrets file was kept")
	}
	cfg, err := config.Load(p.GlobalConfig(), "", validationEnv(p))
	if err != nil || cfg.SecretsStore != "keychain" {
		t.Errorf("config = %+v, %v", cfg.SecretsStore, err)
	}
	if !strings.Contains(s.Render(), "macOS Keychain") {
		t.Errorf("summary = %s", s.Render())
	}
}

func TestStoreStepKeychainDeclinedKeepsFile(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("Keychain is macOS only")
	}
	p := testPaths(t)
	if err := os.MkdirAll(p.ConfigDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.GlobalConfig(), []byte("secrets_store = \"file\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := secrets.Set(p.SecretsFile(), "OPENCODE_API_KEY", "oc-old-012345678901234567890123456789"); err != nil {
		t.Fatal(err)
	}
	kc := &fakeStore{name: "keychain", values: map[string]string{}}
	pr := &fakePrompter{choices: []int{0}, confirms: []bool{false}}
	store, kind, err := StoreStep(context.Background(), Options{
		Paths: p, Prompter: pr, Summary: &Summary{},
		Keychain: func(bool) (secrets.Store, error) { return kc, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if kind != "file" || store.Name() != "file" {
		t.Errorf("store = %v %q", store, kind)
	}
	keys, _ := secrets.Keys(p.SecretsFile())
	if len(keys) != 1 {
		t.Errorf("file keys = %q", keys)
	}
}
