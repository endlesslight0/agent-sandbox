//go:build darwin

package fspath

import "testing"

// pathconf and the read-only name probe must agree. t.TempDir() is on the
// default APFS volume (case-insensitive) on a stock Mac.
func TestCaseSensitiveAgreesWithProbe(t *testing.T) {
	dir := t.TempDir()
	byPathconf, err := CaseSensitive(dir)
	if err != nil {
		t.Fatal(err)
	}
	byProbe, err := probeCaseSensitive(dir)
	if err != nil {
		t.Fatal(err)
	}
	if byPathconf != byProbe {
		t.Errorf("pathconf says case-sensitive=%v, probe says %v for %s", byPathconf, byProbe, dir)
	}
}
