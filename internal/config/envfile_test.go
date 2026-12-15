package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeEnv(t *testing.T, text string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "secrets.env")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestReadEnvFilePreservesValues(t *testing.T) {
	path := writeEnv(t, "# comment\nSPACES=  value with = inside  \nA=1\n")
	vars, err := ReadEnvFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(vars) != 2 || vars[0].Name != "SPACES" || vars[0].Value != "  value with = inside  " || vars[1].Value != "1" {
		t.Errorf("vars = %+v", vars)
	}
}

func TestReadEnvFileAcceptedNames(t *testing.T) {
	// Both podman's --env-file and Apple container's --env accept these.
	for _, name := range []string{"GOOD", "MY-VAR", "1BAD", "A.B", "A B", "A-B_C.1"} {
		if err := CheckEnvName(name); err != nil {
			t.Errorf("CheckEnvName(%q) = %v, want accepted", name, err)
		}
	}
	path := writeEnv(t, "MY-VAR=1\n1BAD=2\nA.B=3\nA B=4\nGOOD=5\n")
	vars, err := ReadEnvFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(vars) != 5 || vars[0].Name != "MY-VAR" || vars[3].Name != "A B" {
		t.Errorf("vars = %+v", vars)
	}
}

func TestReadEnvFileBadName(t *testing.T) {
	for _, bad := range []string{
		"", " ", " A", "A ", "A=B", "A\x00B", "A\tB", "A\nB", "A\x7fB",
		"A:B", "A;B", `A"B`, "A/B", "A$B", "AéB", "A\u0085B",
	} {
		if err := CheckEnvName(bad); err == nil {
			t.Errorf("CheckEnvName(%q) accepted", bad)
		}
	}
	path := writeEnv(t, "GOOD=1\n=SECRETVALUE\n")
	_, err := ReadEnvFile(path)
	if err == nil {
		t.Fatal("accepted a bad name")
	}
	if !strings.Contains(err.Error(), ":2:") {
		t.Errorf("err = %v, want the line number", err)
	}
	if strings.Contains(err.Error(), "SECRETVALUE") {
		t.Errorf("error contains the value: %v", err)
	}
	for _, line := range []string{" FOO=SECRETVALUE\n", "FOO =SECRETVALUE\n", "A:B=SECRETVALUE\n", "AéB=SECRETVALUE\n"} {
		path = writeEnv(t, "GOOD=1\n"+line)
		_, err = ReadEnvFile(path)
		if err == nil || !strings.Contains(err.Error(), ":2:") || strings.Contains(err.Error(), "SECRETVALUE") {
			t.Errorf("bad name line %q: err = %v", line, err)
		}
	}
	path = writeEnv(t, "GOOD=1\nA\x00B=SECRETVALUE\n")
	_, err = ReadEnvFile(path)
	if err == nil || !strings.Contains(err.Error(), ":2:") || strings.Contains(err.Error(), "SECRETVALUE") {
		t.Errorf("NUL name: err = %v", err)
	}
}

func TestReadEnvFileRejectsReservedNames(t *testing.T) {
	reserved := []string{
		"HOME", "PATH", "USER", "GIT_CONFIG_COUNT", "HTTP_PROXY", "HTTPS_PROXY",
		"http_proxy", "https_proxy", "NO_PROXY", "no_proxy",
		"GOMODCACHE", "GOCACHE", "npm_config_cache", "PIP_CACHE_DIR",
		"TERM", "COLORTERM", "LANG", "ZELLIJ",
		"DISABLE_TELEMETRY", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC",
	}
	for _, name := range reserved {
		path := writeEnv(t, "GOOD=1\n"+name+"=SECRETVALUE\n")
		_, err := ReadEnvFile(path)
		if err == nil {
			t.Errorf("%s accepted in secrets", name)
			continue
		}
		if !strings.Contains(err.Error(), ":2:") || !strings.Contains(err.Error(), name) || !strings.Contains(err.Error(), "reserved") {
			t.Errorf("%s: err = %v, want line, name and reserved", name, err)
		}
		if strings.Contains(err.Error(), "SECRETVALUE") {
			t.Errorf("%s: error contains the value: %v", name, err)
		}
	}
}

func TestReadEnvFileMissing(t *testing.T) {
	vars, err := ReadEnvFile(filepath.Join(t.TempDir(), "missing"))
	if err != nil || vars != nil {
		t.Errorf("missing = %+v, %v", vars, err)
	}
}
