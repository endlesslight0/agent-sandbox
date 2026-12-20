//go:build darwin

package app

import (
	"context"
	"errors"
	"io"
	"os"

	"golang.org/x/term"

	"k8c.io/agent-sandbox/internal/applecontainer"
	"k8c.io/agent-sandbox/internal/config"
	"k8c.io/agent-sandbox/internal/doctor"
	"k8c.io/agent-sandbox/internal/engine"
	"k8c.io/agent-sandbox/internal/image"
	"k8c.io/agent-sandbox/internal/secrets"
	"k8c.io/agent-sandbox/internal/setup"
)

// Setup runs the interactive first-time flow. It refuses without a terminal
// so a secret is never read from a pipe.
func Setup(ctx context.Context, out io.Writer) (int, error) {
	if !term.IsTerminal(int(os.Stdin.Fd())) || !term.IsTerminal(int(os.Stdout.Fd())) {
		return 1, errors.New("run `agent-sandbox setup` in a terminal")
	}
	p, err := hostPaths(os.Getenv)
	if err != nil {
		return 1, err
	}
	cfg := config.Defaults()
	cfgErr := error(nil)
	if c, err := config.Load(p.GlobalConfig(), "", setupConfigEnv(p)); err == nil {
		cfg = c
	} else {
		cfgErr = err
	}
	store, err := secrets.Open(cfg.SecretsStore, p.SecretsFile(), secrets.ServiceFor(p), secrets.ExecRunner{}, cfg.KeychainPrompt)
	if err != nil {
		return 1, err
	}
	e := newEngine()
	checks := doctor.Run(setupProbes(ctx, p, e, cfgErr))
	failures, serviceStopped := doctor.Blocking(checks)
	err = setup.Run(ctx, setup.Options{
		Paths:           p,
		Prompter:        setup.NewTerminal(os.Stdin, out),
		Output:          setup.ExecOutput{},
		Capture:         setup.ExecCapture{Out: out},
		RuntimeFailures: failures,
		ServiceStopped:  serviceStopped,
		StartService:    startContainerService(e, engine.Stdio{In: os.Stdin, Out: out, Err: os.Stderr}),
		RecheckRuntime: func(ctx context.Context) ([]doctor.Check, bool, error) {
			failures, stopped := doctor.Blocking(doctor.Run(setupProbes(ctx, p, e, cfgErr)))
			return failures, stopped, nil
		},
		Volumes:              e,
		CaseProbes:           caseProbes{home: p.Home, out: setup.ExecOutput{}},
		AllowCaseInsensitive: cfg.AllowCaseInsensitiveFS,
		Store:                store,
		StoreKind:            config.SecretsStoreKind(cfg.SecretsStore),
		KeychainService:      secrets.ServiceFor(p),
		KeychainPrompt:       cfg.KeychainPrompt,
		BaseImage:            baseImageTag(ctx, e, p, cfg.Base),
		BuildBase: func(ctx context.Context) (string, error) {
			return image.EnsureBase(ctx, e, cfg.Base, p.BaseOverrideDir(), p.RuntimeDir, image.BuildOptions{}, false, out)
		},
	})
	if err != nil {
		return 1, err
	}
	return 0, nil
}

// startContainerService starts the Apple container service through the
// wrapper with inherited stdio. Like runtimeProbes it checks the engine type:
// a wrapped or replaced engine is an error, not a panic.
func startContainerService(e engine.Engine, stdio engine.Stdio) func(context.Context) error {
	return func(ctx context.Context) error {
		client, ok := e.(applecontainer.Client)
		if !ok {
			return errors.New("starting the container service needs the Apple container client")
		}
		return client.Start(ctx, stdio)
	}
}
