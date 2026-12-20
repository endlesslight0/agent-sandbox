package setup

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"k8c.io/agent-sandbox/internal/secrets"
)

const testOpenCodeKey = "oc-fake-key-012345678901234567890123456789012345678901234"

func skipWithoutSQLite3(t *testing.T) {
	t.Helper()
	if _, err := os.Stat(sqlite3Path); err != nil {
		t.Skip("/usr/bin/sqlite3 is not available")
	}
}

type fakeOutput struct {
	calls   [][]string
	handler func(args []string) ([]byte, error)
}

func (f *fakeOutput) Output(_ context.Context, name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, append([]string{name}, args...))
	return f.handler(args)
}

func (f *fakeOutput) keyQueries() int {
	n := 0
	for _, c := range f.calls {
		for _, a := range c {
			if strings.Contains(a, " as key ") || strings.Contains(a, "as key from") {
				n++
			}
		}
	}
	return n
}

func sqliteMetadata() ([]byte, error) {
	return []byte(`[{"updated":1792315231266,"type":"key","key_len":51}]`), nil
}

func sqliteKey() ([]byte, error) {
	return []byte(`[{"key":"` + testOpenCodeKey + `"}]`), nil
}

func TestChooseSource(t *testing.T) {
	v2 := &openCodeMeta{Source: "v2"}
	v1 := &openCodeMeta{Source: "v1"}
	if got, note := chooseSource(v2, v1); got != v2 || note == "" {
		t.Errorf("both: %+v, %q", got, note)
	}
	if got, note := chooseSource(nil, v1); got != v1 || note != "" {
		t.Errorf("v1: %+v, %q", got, note)
	}
	if got, note := chooseSource(v2, nil); got != v2 || note != "" {
		t.Errorf("v2: %+v, %q", got, note)
	}
	if got, _ := chooseSource(nil, nil); got != nil {
		t.Errorf("none: %+v", got)
	}
}

func TestOpenCodeImportV2(t *testing.T) {
	skipWithoutSQLite3(t)
	p := testPaths(t)
	db := filepath.Join(p.Home, ".local/share/opencode/opencode.db")
	if err := os.MkdirAll(filepath.Dir(db), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(db, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	out := &fakeOutput{handler: func(args []string) ([]byte, error) {
		if strings.Contains(args[len(args)-1], "length(") {
			return sqliteMetadata()
		}
		return sqliteKey()
	}}
	pr := &fakePrompter{confirms: []bool{true, true}}
	_, err := OpenCodeStep(context.Background(), Options{
		Paths: p, Prompter: pr, Output: out,
		LookPath: func(string) (string, error) { return "", os.ErrNotExist },
	})
	if err != nil {
		t.Fatal(err)
	}
	keys, _ := secrets.Keys(p.SecretsFile())
	if len(keys) != 1 || keys[0] != "OPENCODE_API_KEY" {
		t.Errorf("keys = %q", keys)
	}
	b, _ := os.ReadFile(p.SecretsFile())
	if !strings.Contains(string(b), testOpenCodeKey) {
		t.Error("v2 key not saved")
	}
	if strings.Contains(pr.out.String(), testOpenCodeKey) {
		t.Error("output contains the key")
	}
	for _, q := range pr.prompts {
		if strings.Contains(q, "[Y/n]") || strings.Contains(q, "[y/N]") {
			t.Errorf("import prompt hardcodes the terminal suffix: %q", q)
		}
	}
	all := pr.out.String() + strings.Join(pr.prompts, "\n")
	for _, want := range []string{"Import this key?", "y: copy it", "n: do not copy it"} {
		if !strings.Contains(all, want) {
			t.Errorf("import prompt lacks %q:\n%s", want, all)
		}
	}
	if out.keyQueries() != 1 {
		t.Errorf("key queries = %d, want 1", out.keyQueries())
	}
	for _, c := range out.calls {
		if c[0] != "/usr/bin/sqlite3" || c[1] != "-readonly" || !strings.Contains(strings.Join(c, " "), "mode=ro") {
			t.Errorf("sqlite3 call = %q", c)
		}
		for _, a := range c {
			if strings.Contains(a, testOpenCodeKey) {
				t.Error("key in argv")
			}
		}
	}
	if _, err := os.Stat(filepath.Join(p.HomeSeedDir(), ".config", "opencode", "opencode.json")); err != nil {
		t.Errorf("opencode seed missing: %v", err)
	}
}

func TestOpenCodeNoImportNeverReadsKey(t *testing.T) {
	skipWithoutSQLite3(t)
	p := testPaths(t)
	db := filepath.Join(p.Home, ".local/share/opencode/opencode.db")
	if err := os.MkdirAll(filepath.Dir(db), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(db, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	out := &fakeOutput{handler: func(args []string) ([]byte, error) { return sqliteMetadata() }}
	pr := &fakePrompter{confirms: []bool{true, false}, secrets: []string{testOpenCodeKey}}
	_, err := OpenCodeStep(context.Background(), Options{
		Paths: p, Prompter: pr, Output: out,
		LookPath: func(string) (string, error) { return "", os.ErrNotExist },
	})
	if err != nil {
		t.Fatal(err)
	}
	if out.keyQueries() != 0 {
		t.Errorf("key read after No: %d queries", out.keyQueries())
	}
	if !strings.Contains(pr.out.String(), "opencode.ai") {
		t.Errorf("no console hint: %s", pr.out.String())
	}
	keys, _ := secrets.Keys(p.SecretsFile())
	if len(keys) != 1 {
		t.Errorf("paste fallback did not save: %q", keys)
	}
}

func TestOpenCodeV1Import(t *testing.T) {
	p := testPaths(t)
	auth := filepath.Join(p.Home, ".local/share/opencode/auth.json")
	if err := os.MkdirAll(filepath.Dir(auth), 0o700); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(map[string]any{"opencode-go": map[string]any{"type": "api", "key": testOpenCodeKey}})
	if err := os.WriteFile(auth, b, 0o600); err != nil {
		t.Fatal(err)
	}
	pr := &fakePrompter{confirms: []bool{true, true}}
	out := &fakeOutput{handler: func([]string) ([]byte, error) { return nil, os.ErrNotExist }}
	_, err := OpenCodeStep(context.Background(), Options{
		Paths: p, Prompter: pr, Output: out,
		LookPath: func(string) (string, error) { return "", os.ErrNotExist },
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(pr.out.String(), "OpenCode v1") {
		t.Errorf("v1 not named: %s", pr.out.String())
	}
	if !strings.Contains(string(mustRead(t, p.SecretsFile())), testOpenCodeKey) {
		t.Error("v1 key not saved")
	}
}

// An imported key that cannot be saved (here: too short) is a failure like
// any other: print the reason without the value and fall back to the
// hidden paste (spec 13.3 step 5).
func TestOpenCodeImportSaveFailureFallsBackToPaste(t *testing.T) {
	p := testPaths(t)
	auth := filepath.Join(p.Home, ".local/share/opencode/auth.json")
	if err := os.MkdirAll(filepath.Dir(auth), 0o700); err != nil {
		t.Fatal(err)
	}
	const badKey = "oc-short"
	b, _ := json.Marshal(map[string]any{"opencode-go": map[string]any{"type": "api", "key": badKey}})
	if err := os.WriteFile(auth, b, 0o600); err != nil {
		t.Fatal(err)
	}
	pr := &fakePrompter{confirms: []bool{true, true}, secrets: []string{testOpenCodeKey}}
	out := &fakeOutput{handler: func([]string) ([]byte, error) { return nil, os.ErrNotExist }}
	imported, err := OpenCodeStep(context.Background(), Options{
		Paths: p, Prompter: pr, Output: out,
		LookPath: func(string) (string, error) { return "", os.ErrNotExist },
	})
	if err != nil {
		t.Fatalf("import save failure aborted setup: %v", err)
	}
	if imported {
		t.Error("pasted key reported as imported")
	}
	if !strings.Contains(pr.out.String(), "Couldn't save the imported key") {
		t.Errorf("no reason printed: %s", pr.out.String())
	}
	if strings.Contains(pr.out.String(), badKey) {
		t.Error("output contains the imported key")
	}
	if !strings.Contains(string(mustRead(t, p.SecretsFile())), testOpenCodeKey) {
		t.Error("pasted key not saved")
	}
}

func TestOpenCodeUnknownFormatFallsBackToPaste(t *testing.T) {
	skipWithoutSQLite3(t)
	p := testPaths(t)
	db := filepath.Join(p.Home, ".local/share/opencode/opencode.db")
	if err := os.MkdirAll(filepath.Dir(db), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(db, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	out := &fakeOutput{handler: func([]string) ([]byte, error) {
		return []byte(`[{"updated":1,"type":"api","key_len":51}]`), nil
	}}
	pr := &fakePrompter{confirms: []bool{true}, secrets: []string{testOpenCodeKey}}
	_, err := OpenCodeStep(context.Background(), Options{
		Paths: p, Prompter: pr, Output: out,
		LookPath: func(string) (string, error) { return "", os.ErrNotExist },
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(pr.out.String(), "Couldn't read a key") {
		t.Errorf("no unknown-format message: %s", pr.out.String())
	}
	if out.keyQueries() != 0 {
		t.Error("key read for unknown format")
	}
}

func TestOpenCodeExistingKeepReplaceRemove(t *testing.T) {
	for name, choice := range map[string]int{"keep": 0, "replace": 1, "remove": 2} {
		t.Run(name, func(t *testing.T) {
			p := testPaths(t)
			if err := secrets.Set(p.SecretsFile(), "OPENCODE_API_KEY", testOpenCodeKey); err != nil {
				t.Fatal(err)
			}
			pr := &fakePrompter{choices: []int{choice}, confirms: []bool{true, true}, secrets: []string{testOpenCodeKey}}
			out := &fakeOutput{handler: func([]string) ([]byte, error) { return nil, os.ErrNotExist }}
			_, err := OpenCodeStep(context.Background(), Options{
				Paths: p, Prompter: pr, Output: out,
				LookPath: func(string) (string, error) { return "", os.ErrNotExist },
			})
			if err != nil {
				t.Fatal(err)
			}
			keys, _ := secrets.Keys(p.SecretsFile())
			switch choice {
			case 0:
				if len(keys) != 1 {
					t.Errorf("keep keys = %q", keys)
				}
			case 2:
				if len(keys) != 0 {
					t.Errorf("remove keys = %q", keys)
				}
			}
		})
	}
}

func TestSeedOpenCode(t *testing.T) {
	dir := t.TempDir()
	if err := SeedOpenCode(dir, true); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, ".config", "opencode", "opencode.json"))
	var cfg struct {
		Permissions []struct{ Action, Resource, Effect string } `json:"permissions"`
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range cfg.Permissions {
		if r.Action == "*" && r.Resource == "*" && r.Effect == "allow" {
			found = true
		}
	}
	if !found {
		t.Errorf("permissions = %+v", cfg.Permissions)
	}
	if err := SeedOpenCode(t.TempDir(), false); err != nil {
		t.Fatal(err)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// `opencode debug paths` runs in / but setup resolves its answer in its own
// cwd (normally the agent-writable project): a relative data or db path is
// refused, never resolved there.
func TestOpenCodePathsRefusesRelativePaths(t *testing.T) {
	for name, printed := range map[string]string{
		"relative data": "data .\n",
		"relative db":   "db opencode.db\n",
		"dot-dot data":  "data ../x\n",
	} {
		t.Run(name, func(t *testing.T) {
			p := testPaths(t)
			out := &fakeOutput{handler: func([]string) ([]byte, error) { return []byte(printed), nil }}
			_, err := openCodePaths(context.Background(), Options{
				Paths: p, Output: out,
				LookPath: func(string) (string, error) { return "/opt/homebrew/bin/opencode", nil },
			})
			if err == nil || !strings.Contains(err.Error(), "absolute") {
				t.Errorf("openCodePaths with %q = %v, want a refusal of the relative path", printed, err)
			}
		})
	}
}
