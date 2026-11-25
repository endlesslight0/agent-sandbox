package engine

import (
	"bytes"
	"context"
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
