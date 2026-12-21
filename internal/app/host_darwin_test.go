//go:build darwin

package app

import (
	"context"
	"strings"
	"testing"
)

func TestAppleEngineSelectedOnDarwin(t *testing.T) {
	if got := newEngine().Name(); got != "container" {
		t.Errorf("newEngine().Name() = %q, want container", got)
	}
}

func TestRunRefusedOnDarwin(t *testing.T) {
	code, err := Run(context.Background(), RunOptions{Name: "default"})
	if code != 1 || err == nil || !strings.Contains(err.Error(), "not supported yet") {
		t.Errorf("Run = %d, %v; want exit 1 and a not-supported-yet refusal", code, err)
	}
}
