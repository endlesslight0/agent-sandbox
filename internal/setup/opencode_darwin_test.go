//go:build darwin

package setup

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"k8c.io/agent-sandbox/internal/secrets"
)

const v2RealKey = "oc-v2-real-file-key-012345678901234567890123456789"
const v1RealKey = "oc-v1-real-file-key-012345678901234567890123456789"

func makeOpenCodeDB(t *testing.T, path, typ, key string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	value, _ := json.Marshal(map[string]any{"type": typ, "key": key})
	sql := `create table credential (integration_id text, active integer, time_updated integer, value text);
insert into credential values ('opencode-go', 1, 1792315231266, ` + sqliteQuote(string(value)) + `);`
	if out, err := exec.Command("/usr/bin/sqlite3", path, sql).CombinedOutput(); err != nil {
		t.Fatalf("sqlite3: %v\n%s", err, out)
	}
}

func sqliteQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

func writeAuth(t *testing.T, path, key string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(map[string]any{"opencode-go": map[string]any{"type": "api", "key": key}})
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestOpenCodeRealStores(t *testing.T) {
	if _, err := os.Stat("/usr/bin/sqlite3"); err != nil {
		t.Skip("/usr/bin/sqlite3 not available")
	}
	type testCase struct {
		name     string
		db       bool
		auth     bool
		typ      string
		symlink  bool
		want     string
		prompt   string
		confirms []bool
		secret   string
	}
	for _, tt := range []testCase{
		{name: "v2 only", db: true, typ: "key", want: v2RealKey, confirms: []bool{true, true}},
		{name: "v1 only", auth: true, want: v1RealKey, confirms: []bool{true, true}, prompt: "OpenCode v1"},
		{name: "both", db: true, auth: true, typ: "key", want: v2RealKey, confirms: []bool{true, true}, prompt: "ignored an older key"},
		{name: "unknown type", db: true, typ: "api", confirms: []bool{true}, secret: v1RealKey, prompt: "Couldn't read a key"},
		{name: "symlink", db: true, typ: "key", symlink: true, confirms: []bool{true}, secret: v1RealKey, prompt: "Couldn't read a key"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := testPaths(t)
			data := filepath.Join(p.Home, ".local", "share", "opencode")
			db := filepath.Join(data, "opencode.db")
			if tt.db {
				makeOpenCodeDB(t, db, tt.typ, v2RealKey)
			}
			if tt.symlink {
				real := filepath.Join(data, "real.db")
				if err := os.Rename(db, real); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(real, db); err != nil {
					t.Fatal(err)
				}
			}
			if tt.auth {
				writeAuth(t, filepath.Join(data, "auth.json"), v1RealKey)
			}
			pr := &fakePrompter{confirms: tt.confirms, secrets: []string{tt.secret}}
			_, err := OpenCodeStep(context.Background(), Options{
				Paths: p, Prompter: pr, Output: ExecOutput{},
				LookPath: func(string) (string, error) { return "", os.ErrNotExist },
			})
			if err != nil {
				t.Fatal(err)
			}
			keys, _ := secrets.Keys(p.SecretsFile())
			if len(keys) != 1 {
				t.Fatalf("keys = %q", keys)
			}
			b, _ := os.ReadFile(p.SecretsFile())
			if !strings.Contains(string(b), tt.want) {
				t.Error("saved key is not the expected source")
			}
			all := pr.out.String() + "\n" + strings.Join(pr.prompts, "\n")
			if tt.prompt != "" && !strings.Contains(all, tt.prompt) {
				t.Errorf("output/prompts = %q, want %q", all, tt.prompt)
			}
			if strings.Contains(pr.out.String(), v2RealKey) || strings.Contains(pr.out.String(), v1RealKey) {
				t.Error("output contains a key")
			}
		})
	}
}

func TestOpenCodeSymlinkedDataDirFallsBackToPaste(t *testing.T) {
	p := testPaths(t)
	base := filepath.Join(p.Home, ".local", "share")
	if err := os.MkdirAll(base, 0o700); err != nil {
		t.Fatal(err)
	}
	real := filepath.Join(p.Home, "real-opencode")
	writeAuth(t, filepath.Join(real, "auth.json"), v1RealKey)
	if err := os.Symlink(real, filepath.Join(base, "opencode")); err != nil {
		t.Fatal(err)
	}
	pr := &fakePrompter{confirms: []bool{true}, secrets: []string{v1RealKey}}
	_, err := OpenCodeStep(context.Background(), Options{
		Paths: p, Prompter: pr, Output: ExecOutput{},
		LookPath: func(string) (string, error) { return "", os.ErrNotExist },
	})
	if err != nil {
		t.Fatal(err)
	}
	all := pr.out.String() + strings.Join(pr.prompts, "\n")
	if !strings.Contains(all, "Couldn't read a key") {
		t.Errorf("symlinked data dir not refused: %s", all)
	}
	if !strings.Contains(string(mustRead(t, p.SecretsFile())), v1RealKey) {
		t.Error("paste fallback did not save the key")
	}
	if fi, err := os.Lstat(filepath.Join(base, "opencode")); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Error("setup replaced or followed the symlink")
	}
}
