//go:build darwin

package app

import (
	"context"
	"errors"
	"io"
	"os"

	"golang.org/x/term"

	"k8c.io/agent-sandbox/internal/paths"
	"k8c.io/agent-sandbox/internal/setup"
)

// Setup runs the interactive first-time flow. It refuses without a terminal
// so a secret is never read from a pipe.
func Setup(ctx context.Context, out io.Writer) (int, error) {
	if !term.IsTerminal(int(os.Stdin.Fd())) || !term.IsTerminal(int(os.Stdout.Fd())) {
		return 1, errors.New("run `agent-sandbox setup` in a terminal")
	}
	p, err := paths.FromEnv(os.Getenv)
	if err != nil {
		return 1, err
	}
	if err := setup.Run(ctx, setup.Options{
		Paths:    p,
		Prompter: setup.NewTerminal(os.Stdin, out),
		Runner:   setup.ExecRunner{In: os.Stdin, Out: out, Err: os.Stderr},
		Output:   setup.ExecOutput{},
		Capture:  setup.ExecCapture{},
	}); err != nil {
		return 1, err
	}
	return 0, nil
}
