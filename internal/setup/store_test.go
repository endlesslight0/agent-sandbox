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
	// Migration is tied to the choice being applied (spec 13.2): a declined
	// switch copies nothing into the Keychain (doctor would warn about the
	// stranded items).
	if kc.sets != 0 || len(kc.keys) != 0 {
		t.Errorf("declined switch wrote Keychain items: %+v", kc)
	}
}

// The other direction: a declined switch from the Keychain to the file
// leaves no secrets.env behind.
func TestStoreStepFileDeclinedKeepsKeychain(t *testing.T) {
	p := testPaths(t)
	if err := os.MkdirAll(p.ConfigDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.GlobalConfig(), []byte("secrets_store = \"keychain\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	kc := &fakeStore{name: "keychain"}
	_ = kc.Set(ctx, "OPENCODE_API_KEY", "oc-keychain-value")
	pr := &fakePrompter{choices: []int{1}, confirms: []bool{false}}
	store, kind, err := StoreStep(ctx, Options{
		Paths: p, Prompter: pr, Summary: &Summary{}, StoreKind: "keychain", Store: kc,
		Keychain: func(bool) (secrets.Store, error) { return kc, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if kind != "keychain" || store != kc {
		t.Errorf("store = %v %q", store, kind)
	}
	if _, err := os.Stat(p.SecretsFile()); !os.IsNotExist(err) {
		t.Errorf("declined switch wrote %s (stat err %v)", p.SecretsFile(), err)
	}
	if kc.removes != 0 || kc.values["OPENCODE_API_KEY"] != "oc-keychain-value" {
		t.Errorf("declined switch changed the Keychain: %+v", kc)
	}
}

// Choosing the file store while the config already says file still offers
// to move stranded Keychain items (the state doctor warns about) into
// secrets.env. A key already in the file keeps the file's value and its
// Keychain item is left for the user.
func TestStoreStepFileMigratesStrandedKeychainKeys(t *testing.T) {
	for _, accept := range []bool{true, false} {
		p := testPaths(t)
		if err := secrets.Set(p.SecretsFile(), "OPENCODE_API_KEY", "oc-file-value"); err != nil {
			t.Fatal(err)
		}
		kc := &fakeStore{name: "keychain"}
		ctx := context.Background()
		_ = kc.Set(ctx, "CLAUDE_CODE_OAUTH_TOKEN", "sk-ant-oat01-stranded")
		_ = kc.Set(ctx, "OPENCODE_API_KEY", "oc-keychain-value")
		pr := &fakePrompter{choices: []int{1}, confirms: []bool{accept}}
		s := &Summary{}
		store, kind, err := StoreStep(ctx, Options{
			Paths: p, Prompter: pr, Summary: s,
			Keychain: func(bool) (secrets.Store, error) { return kc, nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		if kind != "file" || store.Name() != "file" {
			t.Errorf("accept=%v: store = %v %q", accept, store, kind)
		}
		if len(pr.confirmQuestions) != 1 || !strings.Contains(pr.confirmQuestions[0], "Keychain") {
			t.Errorf("accept=%v: confirms = %q", accept, pr.confirmQuestions)
		}
		file := secrets.FileStore{Path: p.SecretsFile()}
		claude, _ := file.Get(ctx, "CLAUDE_CODE_OAUTH_TOKEN")
		oc, _ := file.Get(ctx, "OPENCODE_API_KEY")
		if oc != "oc-file-value" {
			t.Errorf("accept=%v: file value replaced: %q", accept, oc)
		}
		if accept {
			if claude != "sk-ant-oat01-stranded" {
				t.Errorf("stranded key not migrated: %q", claude)
			}
			if _, ok := kc.values["CLAUDE_CODE_OAUTH_TOKEN"]; ok {
				t.Error("migrated Keychain item not removed")
			}
			if kc.values["OPENCODE_API_KEY"] != "oc-keychain-value" {
				t.Error("conflicting Keychain item removed")
			}
			if !strings.Contains(pr.out.String(), "OPENCODE_API_KEY") {
				t.Errorf("conflict not named: %q", pr.out.String())
			}
		} else if claude != "" || kc.sets != 2 || kc.removes != 0 {
			t.Errorf("declined migration changed stores: file=%q kc=%+v", claude, kc)
		}
		if strings.Contains(pr.out.String(), "stranded") || strings.Contains(s.Render(), "stranded") {
			t.Error("a value was printed")
		}
		if b, _ := os.ReadFile(p.GlobalConfig()); strings.Contains(string(b), "secrets_store") {
			t.Errorf("accept=%v: config written: %s", accept, b)
		}
	}
}

// Choosing the Keychain while the config already selects it is not a
// switch: no secrets.env key is copied over a live Keychain item without
// asking. Keys left in secrets.env (the stranded keys doctor warns about)
// are listed and offered for a move (spec 13.2); a key already in the
// Keychain keeps the Keychain's value and its file line is named and left.
func TestStoreStepKeychainMigratesStrandedFileKeys(t *testing.T) {
	for _, accept := range []bool{true, false} {
		p := testPaths(t)
		if err := os.MkdirAll(p.ConfigDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p.GlobalConfig(), []byte("secrets_store = \"keychain\"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		file := secrets.FileStore{Path: p.SecretsFile()}
		if err := file.Set(ctx, "OPENCODE_API_KEY", "oc-stale-file-value"); err != nil {
			t.Fatal(err)
		}
		if err := file.Set(ctx, "CLAUDE_CODE_OAUTH_TOKEN", "sk-ant-oat01-stranded"); err != nil {
			t.Fatal(err)
		}
		kc := &fakeStore{name: "keychain"}
		_ = kc.Set(ctx, "OPENCODE_API_KEY", "oc-live-keychain-value")
		kc.sets = 0
		pr := &fakePrompter{choices: []int{0}, confirms: []bool{accept}}
		s := &Summary{}
		store, kind, err := StoreStep(ctx, Options{
			Paths: p, Prompter: pr, Summary: s, StoreKind: "keychain", Store: kc,
			Keychain: func(bool) (secrets.Store, error) { return kc, nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		if kind != "keychain" || store != kc {
			t.Errorf("accept=%v: store = %v %q", accept, store, kind)
		}
		if kc.values["OPENCODE_API_KEY"] != "oc-live-keychain-value" {
			t.Errorf("accept=%v: live Keychain item overwritten from secrets.env: %q", accept, kc.values["OPENCODE_API_KEY"])
		}
		if oc, _ := file.Get(ctx, "OPENCODE_API_KEY"); oc != "oc-stale-file-value" {
			t.Errorf("accept=%v: conflicting file line removed: %q", accept, oc)
		}
		if !strings.Contains(pr.out.String(), "OPENCODE_API_KEY") {
			t.Errorf("accept=%v: conflict not named: %q", accept, pr.out.String())
		}
		if len(pr.confirmQuestions) != 1 || !strings.Contains(pr.confirmQuestions[0], "CLAUDE_CODE_OAUTH_TOKEN") ||
			strings.Contains(pr.confirmQuestions[0], "OPENCODE_API_KEY") || !pr.confirmDefaults[0] {
			t.Errorf("accept=%v: confirms = %q defaults %v", accept, pr.confirmQuestions, pr.confirmDefaults)
		}
		claude, _ := file.Get(ctx, "CLAUDE_CODE_OAUTH_TOKEN")
		if accept {
			if kc.values["CLAUDE_CODE_OAUTH_TOKEN"] != "sk-ant-oat01-stranded" || claude != "" {
				t.Errorf("stranded key not moved: keychain %v, file %q", kc.values, claude)
			}
		} else if claude != "sk-ant-oat01-stranded" || kc.sets != 0 {
			t.Errorf("declined move changed stores: file=%q kc=%+v", claude, kc)
		}
		if strings.Contains(pr.out.String(), "stranded") || strings.Contains(pr.out.String(), "oc-") || strings.Contains(s.Render(), "oc-") {
			t.Error("a value was printed")
		}
	}
}

// keychain_prompt gives an item its asking ACL only when the item is written.
// With it set, setup offers to re-add the Keychain items it did not just
// write (items made before the setting never ask otherwise); without it,
// nothing is asked or rewritten.
func TestStoreStepKeychainReappliesPromptToExistingItems(t *testing.T) {
	for _, prompt := range []bool{false, true} {
		p := testPaths(t)
		kc := &fakeStore{name: "keychain", keys: []string{"CLAUDE_CODE_OAUTH_TOKEN"},
			values: map[string]string{"CLAUDE_CODE_OAUTH_TOKEN": "sk-ant-oat01-old"}}
		pr := &fakePrompter{choices: []int{0}}
		if prompt {
			pr.confirms = []bool{true}
		}
		store, kind, err := StoreStep(context.Background(), Options{
			Paths: p, Prompter: pr, Summary: &Summary{}, StoreKind: "keychain", Store: kc,
			KeychainPrompt: prompt,
			Keychain:       func(bool) (secrets.Store, error) { return kc, nil },
		})
		if err != nil {
			t.Fatalf("prompt=%v: %v", prompt, err)
		}
		if kind != "keychain" || store != kc {
			t.Errorf("prompt=%v: store = %v %q", prompt, store, kind)
		}
		wantSets := 0
		if prompt {
			wantSets = 1
			if len(pr.confirmQuestions) != 1 || !strings.Contains(pr.confirmQuestions[0], "CLAUDE_CODE_OAUTH_TOKEN") ||
				!strings.Contains(pr.confirmQuestions[0], "keychain_prompt") || !pr.confirmDefaults[0] {
				t.Errorf("questions = %q defaults %v", pr.confirmQuestions, pr.confirmDefaults)
			}
			if strings.Contains(pr.out.String(), "sk-ant") {
				t.Error("a value was printed")
			}
		} else if len(pr.confirmQuestions) != 0 {
			t.Errorf("prompt=false asked %q", pr.confirmQuestions)
		}
		if kc.sets != wantSets || kc.values["CLAUDE_CODE_OAUTH_TOKEN"] != "sk-ant-oat01-old" {
			t.Errorf("prompt=%v: sets = %d, values %v; want %d re-add(s) of the same value", prompt, kc.sets, kc.values, wantSets)
		}
	}
}

// Key names may contain spaces (config.CheckEnvName), so every printed
// Keychain delete command shell-quotes the service and the name (spec 13.3).
func TestKeychainDeleteCommandQuotes(t *testing.T) {
	o := Options{StoreKind: "keychain", KeychainService: "agent-sandbox"}
	want := "security delete-generic-password -s agent-sandbox -a 'MY KEY'"
	if got := keyUndo(o, "MY KEY"); !strings.Contains(got, want) {
		t.Errorf("keyUndo = %q, want it to contain %q", got, want)
	}
	if got := keychainDeleteCommand("svc x", "A"); got != "security delete-generic-password -s 'svc x' -a A" {
		t.Errorf("keychainDeleteCommand = %q", got)
	}
}
