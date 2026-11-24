package setup

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"regexp"
)

// CaptureRunner runs a host command and returns its output without writing it
// to the terminal. It is used for `claude setup-token`, whose token must be
// captured and saved, not displayed (D2 revised by the user).
type CaptureRunner interface {
	Capture(ctx context.Context, name string, args ...string) (stdout, stderr []byte, err error)
}

// ExecCapture is the real CaptureRunner. Stdin stays attached for prompts.
type ExecCapture struct{}

func (ExecCapture) Capture(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var out, errb bytes.Buffer
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, &out, &errb
	err := cmd.Run()
	return out.Bytes(), errb.Bytes(), err
}

var tokenRE = regexp.MustCompile(`sk-ant-oat01-[A-Za-z0-9._-]+`)

// extractToken returns the first likely Claude token in captured output.
func extractToken(stdout, stderr []byte) (string, bool) {
	if m := tokenRE.Find(stdout); m != nil {
		return string(m), true
	}
	if m := tokenRE.Find(stderr); m != nil {
		return string(m), true
	}
	return "", false
}
