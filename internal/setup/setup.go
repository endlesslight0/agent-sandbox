// Package setup implements the guided first-time macOS setup (spec 13.2)
// and the key, config, build, volume, verification and summary steps.
package setup

import (
	"context"
	"fmt"

	"k8c.io/agent-sandbox/internal/config"
	"k8c.io/agent-sandbox/internal/doctor"
	"k8c.io/agent-sandbox/internal/paths"
	"k8c.io/agent-sandbox/internal/secrets"
)

// Options are the setup inputs. Paths and Prompter are required; Runner and
// LookPath have real defaults.
type Options struct {
	Paths    paths.Paths
	Prompter Prompter
	Output   OutputRunner
	Capture  CaptureRunner
	LookPath func(string) (string, error)

	// RuntimeFailures and ServiceStopped come from doctor's checks; the
	// caller fills them so this package stays testable without a Mac.
	RuntimeFailures []doctor.Check
	ServiceStopped  bool
	StartService    func(context.Context) error
	// RecheckRuntime re-runs doctor's checks after the service starts; the
	// kernel is often installed by that first start.
	RecheckRuntime func(context.Context) ([]doctor.Check, bool, error)

	Volumes  VolumeLister
	Verifier AgentVerifier

	CaseProbes           CaseProbes
	AllowCaseInsensitive bool
	BaseImage            string // current base image tag, "" if not built
	BuildBase            func(context.Context) (string, error)

	// Store is the credential backend selected by StoreStep. StoreKind is
	// a config secrets_store value; Keychain builds the Keychain store (tests
	// inject a fake so they never touch the real one).
	Store           secrets.Store
	StoreKind       string
	KeychainService string
	KeychainPrompt  bool
	Keychain        func(bool) (secrets.Store, error)

	Permissive bool
	Summary    *Summary
}

func withDefaultStore(o Options) Options {
	if o.Store == nil {
		o.Store = secrets.FileStore{Path: o.Paths.SecretsFile()}
		o.StoreKind = config.SecretsStoreFile
	}
	if o.KeychainService == "" {
		o.KeychainService = secrets.ServiceFor(o.Paths)
	}
	return o
}

// Run is the interactive first-time flow: runtime, case sensitivity, agent
// keys and home seed, default agent and network, base image,
// existing-volume warning, key verification and the summary.
func Run(ctx context.Context, o Options) error {
	if o.Prompter == nil {
		return fmt.Errorf("setup needs a terminal")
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
	o = withDefaultStore(o)
	if o.Keychain == nil {
		o.Keychain = func(prompt bool) (secrets.Store, error) {
			return secrets.NewKeychainStore(secrets.ExecRunner{}, o.KeychainService, prompt), nil
		}
	}
	o.Prompter.Printf("agent-sandbox setup")
	if err := RuntimeStep(ctx, o); err != nil {
		return err
	}
	if err := CaseSensitivityStep(ctx, o); err != nil {
		return err
	}
	permissive, err := o.Prompter.Confirm("Run agents in permissive mode inside the sandbox?", true)
	if err != nil {
		return err
	}
	o.Permissive = permissive
	if !permissive {
		// The Claude and OpenCode steps reseed only the agents they set up,
		// so revoke an earlier permissive seed here (spec 13.6).
		changed, err := RevokePermissive(o.Paths.HomeSeedDir())
		for _, path := range changed {
			o.Summary.Add("Permissive defaults revoked: "+path,
				"run `agent-sandbox setup` again and accept permissive mode; existing sandboxes keep their homes")
		}
		if err != nil {
			return fmt.Errorf("revoking the permissive home seed: %w", err)
		}
	}
	store, kind, err := StoreStep(ctx, o)
	if err != nil {
		return err
	}
	o.Store, o.StoreKind = store, kind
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
	tag, err := BuildStep(ctx, o)
	if err != nil {
		return err
	}
	o.BaseImage = tag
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
