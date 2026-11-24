package setup

import (
	"context"
	"fmt"
	"strings"
	"time"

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

// ContainerVerifier runs the verification command in a throwaway container
// from the base image: no project mount, the secrets env file, the default
// container network and a 60 s timeout. A failed or timed-out run is cleaned
// up by name.
type ContainerVerifier struct {
	SecretsFile string
	Runner      CombinedRunner
}

// NewContainerVerifier builds the real verifier.
func NewContainerVerifier(secretsFile string, r CombinedRunner) *ContainerVerifier {
	return &ContainerVerifier{SecretsFile: secretsFile, Runner: r}
}

func (v *ContainerVerifier) Verify(ctx context.Context, agent, image string) ([]byte, error) {
	cmd, ok := verifyCommands[agent]
	if !ok {
		return nil, fmt.Errorf("unknown agent %q", agent)
	}
	if v.Runner == nil {
		return nil, fmt.Errorf("verification needs a command runner")
	}
	name := fmt.Sprintf("agent-sandbox-verify-%s-%d", agent, time.Now().UnixNano())
	runCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	args := []string{
		"run", "--rm", "--name", name,
		"--env-file", v.SecretsFile,
		"--network", "default",
		image,
	}
	args = append(args, cmd...)
	out, err := v.Runner.CombinedOutput(runCtx, "container", args...)
	if err != nil {
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cleanCancel()
		_, _ = v.Runner.CombinedOutput(cleanCtx, "container", "delete", "--force", name)
	}
	return out, err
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

// VerifyStep is setup step 7: one tiny request per configured agent, after an
// explicit yes. The imported flag makes the prompt mention the imported key
// and defaults verification to Yes.
func VerifyStep(ctx context.Context, o Options, imported bool) error {
	keys, err := secrets.Keys(o.Paths.SecretsFile())
	if err != nil {
		return err
	}
	var agents []string
	if hasKey(keys, claudeKey) || hasKey(keys, "ANTHROPIC_API_KEY") {
		agents = append(agents, "claude")
	}
	if hasKey(keys, openCodeKey) {
		agents = append(agents, "opencode")
	}
	if len(agents) == 0 {
		o.Prompter.Printf("No agent keys are set; nothing to verify.")
		return nil
	}
	if o.BaseImage == "" {
		o.Prompter.Printf("Keys are set, but the base image is not built.")
		o.Prompter.Printf("  Run `agent-sandbox build`, then `agent-sandbox setup` again to verify them.")
		return nil
	}
	if o.Verifier == nil {
		o.Prompter.Printf("No verification runner is available; skipping.")
		return nil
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
		if err := verifyOne(ctx, o, agent); err != nil {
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

func verifyOne(ctx context.Context, o Options, agent string) error {
	label := "Claude"
	key := claudeKey
	if agent == "opencode" {
		label = "OpenCode"
		key = openCodeKey
	}
	for attempt := 0; attempt < 3; attempt++ {
		out, err := o.Verifier.Verify(ctx, agent, o.BaseImage)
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
					err = saveClaudeToken(o, secret)
				} else {
					err = saveOpenCodeKey(o, secret)
				}
				if err != nil {
					return err
				}
				continue
			case 1:
				o.Prompter.Printf("  kept %s", key)
				return nil
			case 2:
				if err := secrets.Remove(o.Paths.SecretsFile(), key); err != nil {
					return err
				}
				o.Prompter.Printf("  removed %s", key)
				return nil
			}
		}
	}
	o.Prompter.Printf("  %s is still rejected after 3 tries; keeping the key.", label)
	return nil
}
