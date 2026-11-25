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

func TestReadEnvFileBadName(t *testing.T) {
	path := writeEnv(t, "GOOD=1\n1BAD=value\n")
	_, err := ReadEnvFile(path)
	if err == nil {
		t.Fatal("accepted a bad name")
	}
	if !strings.Contains(err.Error(), "1BAD") || !strings.Contains(err.Error(), "line") && !strings.Contains(err.Error(), ":2:") {
		t.Errorf("err = %v", err)
	}
	if strings.Contains(err.Error(), "value") {
		t.Errorf("error contains the value: %v", err)
	}
}

func TestReadEnvFileMissing(t *testing.T) {
	vars, err := ReadEnvFile(filepath.Join(t.TempDir(), "missing"))
	if err != nil || vars != nil {
		t.Errorf("missing = %+v, %v", vars, err)
	}
}
