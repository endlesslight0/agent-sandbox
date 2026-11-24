package setup

import (
	"context"
	"fmt"

	"k8c.io/agent-sandbox/internal/doctor"
	"k8c.io/agent-sandbox/internal/paths"
)

// Options are the setup inputs. Paths and Prompter are required; Runner and
// LookPath have real defaults.
type Options struct {
	Paths    paths.Paths
	Prompter Prompter
	Runner   Runner
	Output   OutputRunner
	Capture  CaptureRunner
	LookPath func(string) (string, error)

	// RuntimeFailures and ServiceStopped come from doctor's checks; the
	// caller fills them so this package stays testable without a Mac.
	RuntimeFailures []doctor.Check
	ServiceStopped  bool
	StartService    func(context.Context) error

	Volumes   VolumeLister
	Verifier  AgentVerifier
	BaseImage string // current base image tag, "" if not built
	BuildBase func(context.Context) (string, error)

	Permissive bool
	Summary    *Summary
}

// Run is the interactive first-time flow: runtime, agent keys and home seed,
// default agent and network, base image, existing-volume warning, key
// verification and the summary.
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
	if o.Summary == nil {
		o.Summary = &Summary{}
	}
	o.Prompter.Printf("agent-sandbox setup")
	if err := RuntimeStep(ctx, o); err != nil {
		return err
	}
	permissive, err := o.Prompter.Confirm("Run agents in permissive mode inside the sandbox?", true)
	if err != nil {
		return err
	}
	o.Permissive = permissive
	if err := ClaudeStep(ctx, o); err != nil {
		return err
	}
	imported, err := OpenCodeStep(ctx, o)
	if err != nil {
		return err
	}
	if err := AgentStep(ctx, o); err != nil {
		return err
	}
	if err := BuildStep(ctx, o); err != nil {
		return err
	}
	if err := VolumesStep(ctx, o); err != nil {
		return err
	}
	if err := VerifyStep(ctx, o, imported); err != nil {
		return err
	}
	o.Prompter.Printf("")
	o.Prompter.Printf("%s", o.Summary.Render())
	return nil
}
