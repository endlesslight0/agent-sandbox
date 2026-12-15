package engine

import (
	"bytes"
	"context"
	"errors"
	"testing"
)

func TestStreamEnvIsNotInArgv(t *testing.T) {
	var out bytes.Buffer
	code, err := (CLI{Bin: "/bin/sh"}).Stream(context.Background(),
		Stdio{Out: &out, Err: &out, Env: []string{"ASB_ENGINE_ENV=value-from-env"}},
		"-c", `printf %s "$ASB_ENGINE_ENV"`)
	if err != nil || code != 0 {
		t.Fatalf("code = %d, err = %v, out = %q", code, err, out.String())
	}
	if out.String() != "value-from-env" {
		t.Errorf("out = %q", out.String())
	}
}

func TestExitCode(t *testing.T) {
	ctx := context.Background()
	if code, err := ExitCode(ctx, nil); code != 0 || err != nil {
		t.Errorf("success = %d, %v", code, err)
	}
	if code, err := ExitCode(ctx, &ExitError{Code: 125}); code != 125 || err != nil {
		t.Errorf("exit 125 = %d, %v", code, err)
	}
	boom := errors.New("no such binary")
	if _, err := ExitCode(ctx, boom); !errors.Is(err, boom) {
		t.Errorf("start failure = %v", err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	// The killed child's exit error must not be taken for a probe result.
	if _, err := ExitCode(cancelled, &ExitError{Code: -1}); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled = %v", err)
	}
}
