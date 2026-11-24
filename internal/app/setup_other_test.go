//go:build !darwin

package app

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestLinuxStubsExitTwo(t *testing.T) {
	for name, run := range map[string]func(context.Context, *bytes.Buffer) (int, error){
		"doctor": func(ctx context.Context, b *bytes.Buffer) (int, error) { return Doctor(ctx, b) },
		"setup":  func(ctx context.Context, b *bytes.Buffer) (int, error) { return Setup(ctx, b) },
	} {
		var out bytes.Buffer
		code, err := run(context.Background(), &out)
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if code != 2 {
			t.Errorf("%s exit = %d", name, code)
		}
		if !strings.Contains(out.String(), "not supported on Linux yet") {
			t.Errorf("%s output = %q", name, out.String())
		}
	}
}
