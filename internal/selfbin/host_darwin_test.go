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
