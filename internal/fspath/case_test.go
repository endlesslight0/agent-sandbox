package fspath

import (
	"errors"
	"strings"
	"testing"
)

func TestCheckCaseSensitive(t *testing.T) {
	detect := func(p string) (bool, error) { return !strings.HasPrefix(p, "/vol/ci"), nil }
	dirs := []string{"/vol/cs/proj", "/vol/other"}
	if err := CheckCaseSensitive(dirs, false, detect); err != nil {
		t.Errorf("case-sensitive volumes: %v", err)
	}
	err := CheckCaseSensitive([]string{"/vol/cs/proj", "/vol/ci/proj"}, false, detect)
	if err == nil {
		t.Fatal("case-insensitive volume accepted without the opt-in")
	}
	for _, want := range []string{"/vol/ci/proj", "case-insensitive", ".ENVRC", "allow_case_insensitive_fs"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error lacks %q: %v", want, err)
		}
	}
	if err := CheckCaseSensitive([]string{"/vol/ci/proj"}, true, detect); err != nil {
		t.Errorf("with the opt-in: %v", err)
	}
	if err := CheckCaseSensitive([]string{"/vol/ci/proj"}, false, func(string) (bool, error) {
		return false, errors.New("probe failed")
	}); err == nil || !strings.Contains(err.Error(), "probe failed") {
		t.Errorf("detect error swallowed: %v", err)
	}
}
