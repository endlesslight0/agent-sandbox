package setup

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"k8c.io/agent-sandbox/internal/applecontainer"
	"k8c.io/agent-sandbox/internal/secrets"
)

// VerifyOutcome is what a verification request showed.
type VerifyOutcome string

const (
	VerifyOK      VerifyOutcome = "ok"
	VerifyAuth    VerifyOutcome = "auth"
	VerifyNoGo    VerifyOutcome = "no-go"
	VerifyNetwork VerifyOutcome = "network"
	VerifyError   VerifyOutcome = "error"
)

// AgentVerifier runs one tiny request against an agent's API in a throwaway
// container. ContainerVerifier is the real one; tests use a fake.
type AgentVerifier interface {
	Verify(ctx context.Context, agent, image string) ([]byte, error)
}

// verifyCommands are the one-request commands. They never contain a secret.
var verifyCommands = map[string][]string{
	"claude":   {"claude", "-p", "Reply with OK"},
	"opencode": {"opencode", "run", "Reply with OK"},
}

// KeyUnavailableError means the store did not have a readable key. It names
// the key and the store, never a value.
type KeyUnavailableError struct {
	Name  string
	Store string
	Err   error
}

func (e *KeyUnavailableError) Error() string {
	return fmt.Sprintf("cannot read %s from %s: %v", e.Name, e.Store, e.Err)
}

func (e *KeyUnavailableError) Unwrap() error { return e.Err }

// ContainerVerifier runs the verification command in a throwaway container
// from the base image: no project mount, only that agent's key in the exec
// process environment, the default container network and a 60 s timeout. A
// failed or timed-out run is cleaned up by name; the container is deleted
// either way.
type ContainerVerifier struct {
	Store  secrets.Store
	Runner CombinedRunner
}

// NewContainerVerifier builds the real verifier.
func NewContainerVerifier(store secrets.Store, r CombinedRunner) *ContainerVerifier {
	return &ContainerVerifier{Store: store, Runner: r}
}

func (v *ContainerVerifier) Verify(ctx context.Context, agent, image string) ([]byte, error) {
	cmd, ok := verifyCommands[agent]
	if !ok {
		return nil, fmt.Errorf("unknown agent %q", agent)
	}
	if v.Runner == nil {
		return nil, fmt.Errorf("verification needs a command runner")
	}
	keyName := claudeKey
	if agent == "opencode" {
		keyName = openCodeKey
	}
	if v.Store == nil {
		return nil, errors.New("verification needs a credential store")
	}
	value, err := v.Store.Get(ctx, keyName)
	if err == nil && value == "" {
		err = errors.New("the value is empty")
	}
	if err != nil {
		return nil, &KeyUnavailableError{Name: keyName, Store: v.Store.Name(), Err: err}
	}
	if strings.ContainsAny(value, " \t\r\n") {
		return nil, &KeyUnavailableError{Name: keyName, Store: v.Store.Name(), Err: errors.New("value contains whitespace")}
	}

	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	runCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	name := fmt.Sprintf("agent-sandbox-verify-%s-%d", agent, time.Now().UnixNano())
	defer func() {
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cleanCancel()
		_, _ = v.Runner.CombinedOutput(cleanCtx, nil, "container", applecontainer.RemoveArgs(name)...)
	}()

	// The container is started without secrets; only the exec process gets
	// the agent's key, by name in argv and value in its environment. The
	// argv comes from the Apple container wrapper; this runner keeps setup's
	// working directory and process-group bounds (spec 13.3).
	if _, err := v.Runner.CombinedOutput(runCtx, nil, "container", applecontainer.VerifyRunArgs(name, image)...); err != nil {
		return nil, err
	}
	env := []string{keyName + "=" + value}
	return v.Runner.CombinedOutput(runCtx, env, "container", applecontainer.VerifyExecArgs(name, keyName, cmd)...)
}

// classifyVerifyOutput turns a run into an outcome without keeping or
// printing the output: it may contain a key.
func classifyVerifyOutput(agent string, out []byte, err error) (VerifyOutcome, string) {
	if err == nil {
		return VerifyOK, ""
	}
	s := strings.ToLower(string(out))
	if agent == "opencode" {
		for _, p := range []string{"403", "forbidden", "no opencode go access", "not subscribed", "subscription", "entitlement", "upgrade"} {
			if strings.Contains(s, p) {
				return VerifyNoGo, "no OpenCode Go access"
			}
		}
	}
	for _, p := range []string{"401", "unauthorized", "invalid api key", "invalid_api_key", "authentication", "expired", "revoked", "please run /login", "invalid bearer", "reconnect", "opencode console", "credentials"} {
		if strings.Contains(s, p) {
			return VerifyAuth, "expired or revoked"
		}
	}
	for _, p := range []string{"dial tcp", "connection refused", "no such host", "network is unreachable", "i/o timeout", "timeout", "proxyconnect", "tls handshake", "temporary failure in name resolution"} {
		if strings.Contains(s, p) {
			return VerifyNetwork, "network or runtime error"
		}
	}
	return VerifyError, "verification failed"
}

// VerifyStep is setup step 10 (spec 13.2): one tiny request per configured agent, after an
// explicit yes. The imported flag makes the prompt mention the imported key
// and defaults verification to Yes.
func VerifyStep(ctx context.Context, o Options, imported bool) error {
	o = withDefaultStore(o)
	keys, err := o.Store.Keys(ctx)
	if err != nil {
		return err
	}
	var agents []string
	if hasKey(keys, claudeKey) {
		agents = append(agents, "claude")
	}
	if hasKey(keys, openCodeKey) {
		agents = append(agents, "opencode")
	}
	if len(agents) == 0 {
		o.Prompter.Printf("No keys managed by setup are set; nothing to verify.")
		return nil
	}
	if o.BaseImage == "" {
		o.Prompter.Printf("Keys are set, but the base image is not built.")
		o.Prompter.Printf("  Run `agent-sandbox build`, then `agent-sandbox setup` again to verify them.")
		return nil
	}
	if o.Verifier == nil {
		o.Verifier = NewContainerVerifier(o.Store, ExecCombined{})
	}
	q := "Verify your keys now? One tiny request per agent, uses a little quota"
	if imported {
		q = "Verify your keys now, including the imported OpenCode key? One tiny request per agent, uses a little quota"
	}
	ok, err := o.Prompter.Confirm(q, true)
	if err != nil {
		return err
	}
	if !ok {
		o.Prompter.Printf("Skipped key verification.")
		return nil
	}
	for _, agent := range agents {
		if err := verifyOne(ctx, o, agent, imported); err != nil {
			return err
		}
	}
	return nil
}

func hasKey(keys []string, want string) bool {
	for _, k := range keys {
		if k == want {
			return true
		}
	}
	return false
}

func verifyOne(ctx context.Context, o Options, agent string, imported bool) error {
	label := "Claude"
	key := claudeKey
	if agent == "opencode" {
		label = "OpenCode"
		key = openCodeKey
	}
	for attempt := 0; attempt < 3; attempt++ {
		out, err := o.Verifier.Verify(ctx, agent, o.BaseImage)
		if errors.Is(err, context.Canceled) {
			return err
		}
		var ke *KeyUnavailableError
		if errors.As(err, &ke) {
			o.Prompter.Printf("  ! Couldn't read %s from %s; run `agent-sandbox setup` to set it.", ke.Name, ke.Store)
			return nil
		}
		outcome, detail := classifyVerifyOutput(agent, out, err)
		switch outcome {
		case VerifyOK:
			o.Prompter.Printf("  ✓ %s: the key works", label)
			return nil
		case VerifyNoGo:
			o.Prompter.Printf("  ! %s accepted this key, but it has no OpenCode Go access.", label)
			o.Prompter.Printf("    Use a key from an OpenCode Go subscription (%s), or remove it.", openCodeConsole)
			return nil
		case VerifyNetwork, VerifyError:
			o.Prompter.Printf("  ! Couldn't verify %s (%s); keeping the key.", label, detail)
			o.Prompter.Printf("    Run `agent-sandbox doctor` if it persists.")
			return nil
		case VerifyAuth:
			o.Prompter.Printf("  ✗ %s rejected this key (%s).", label, detail)
			if agent == "claude" {
				o.Prompter.Printf("    Create a new token with `claude setup-token`, then paste it.")
			} else if imported {
				o.Prompter.Printf("    The key from your OpenCode login was rejected; log in to OpenCode again or paste a new key.")
			} else {
				o.Prompter.Printf("    Create a new key in the OpenCode console (%s), then paste it.", openCodeConsole)
			}
			choice, err := o.Prompter.Choose("What now?", []string{"Paste a new key", "Keep it anyway", "Remove it"})
			if err != nil {
				return err
			}
			switch choice {
			case 0:
				question := "  New OpenCode key (hidden): "
				if agent == "claude" {
					question = "  New Claude token (hidden): "
				}
				secret, err := o.Prompter.Secret(question)
				if err != nil {
					return err
				}
				if agent == "claude" {
					err = saveClaudeToken(ctx, o, secret)
				} else {
					err = saveOpenCodeKey(ctx, o, secret)
				}
				if err != nil {
					return err
				}
				continue
			case 1:
				o.Prompter.Printf("  kept %s", key)
				return nil
			case 2:
				if err := o.Store.Remove(ctx, key); err != nil {
					return err
				}
				if fs, ok := o.Store.(secrets.FileStore); ok {
					if err := fs.DeleteIfEmpty(); err != nil {
						return err
					}
				}
				o.Prompter.Printf("  removed %s", key)
				return nil
			}
		}
	}
	o.Prompter.Printf("  %s is still rejected after 3 tries; keeping the key.", label)
	return nil
}
