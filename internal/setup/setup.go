package setup

import (
	"context"
	"fmt"

	"k8c.io/agent-sandbox/internal/paths"
)

// Options are the setup inputs. Paths and Prompter are required; Runner and
// LookPath have real defaults.
type Options struct {
	Paths      paths.Paths
	Prompter   Prompter
	Runner     Runner
	Output     OutputRunner
	Capture    CaptureRunner
	LookPath   func(string) (string, error)
	Permissive bool
}

// Run is the interactive first-time flow. S2 covers the Claude step; later
// slices add OpenCode, the runtime, build, verification and the summary.
func Run(ctx context.Context, o Options) error {
	if o.Prompter == nil {
		return fmt.Errorf("setup needs a terminal")
	}
	if o.Runner == nil {
		o.Runner = ExecRunner{}
	}
	if o.Output == nil {
		o.Output = ExecOutput{}
	}
	if o.Capture == nil {
		o.Capture = ExecCapture{}
	}
	if o.LookPath == nil {
		o.LookPath = defaultLookPath
	}
	o.Prompter.Printf("agent-sandbox setup")
	permissive, err := o.Prompter.Confirm("Run agents in permissive mode inside the sandbox?", true)
	if err != nil {
		return err
	}
	o.Permissive = permissive
	if err := ClaudeStep(ctx, o); err != nil {
		return err
	}
	if err := OpenCodeStep(ctx, o); err != nil {
		return err
	}
	o.Prompter.Printf("")
	o.Prompter.Printf("Done. Next: cd <project> && agent-sandbox")
	return nil
}
