//go:build darwin && !asb_embed

package selfbin

import (
	"strings"
	"testing"
)

// A plain `go build` on a Mac has no Linux binary to put in the sandbox.
func TestStageForHostWithoutEmbed(t *testing.T) {
	if _, _, err := StageForHost("/unused", t.TempDir()); err == nil || !strings.Contains(err.Error(), "make build") {
		t.Errorf("StageForHost = %v, want the 'make build' hint", err)
	}
	if _, err := HashForHost("/unused"); err == nil || !strings.Contains(err.Error(), "make build") {
		t.Errorf("HashForHost = %v, want the 'make build' hint", err)
	}
}

// On macOS the wrapper never runs in the guest: CheckStatic checks the
// embedded guest binary, not the running Mach-O build (spec 4.1). Without an
// embedded guest there is nothing to check here; staging refuses later.
func TestCheckStaticIgnoresTheDarwinWrapperBuild(t *testing.T) {
	if err := CheckStatic(); err != nil {
		t.Errorf("CheckStatic without an embedded guest = %v", err)
	}
}
