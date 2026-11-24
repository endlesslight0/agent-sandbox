package setup

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"

	"k8c.io/agent-sandbox/internal/secrets"
)

const claudeKey = "CLAUDE_CODE_OAUTH_TOKEN"

// ClaudeStep sets up the Claude subscription token and the home seed. With an
// existing key it asks keep/replace/remove first. It never echoes a token.
func ClaudeStep(ctx context.Context, o Options) error {
	keys, err := secrets.Keys(o.Paths.SecretsFile())
	if err != nil {
		return err
	}
	existing := false
	for _, k := range keys {
		if k == claudeKey {
			existing = true
		}
	}
	if existing {
		o.Prompter.Printf("%s: set", claudeKey)
		choice, err := o.Prompter.Choose("Keep, replace or remove it?", []string{"Keep", "Replace", "Remove"})
		if err != nil {
			return err
		}
		switch choice {
		case 0:
			return SeedClaude(o.Paths.HomeSeedDir(), o.Permissive)
		case 2:
			if err := secrets.Remove(o.Paths.SecretsFile(), claudeKey); err != nil {
				return err
			}
			o.Prompter.Printf("removed %s", claudeKey)
			return nil
		}
	} else {
		ok, err := o.Prompter.Confirm("Set up Claude? [Y/n]", true)
		if err != nil {
			return err
		}
		if !ok {
			return nil
		}
	}

	o.Prompter.Printf("Claude Pro")
	o.Prompter.Printf("  This uses your Claude subscription through a long-lived token.")
	o.Prompter.Printf("  The agent inside every sandbox can read the token (README, Residual risks).")
	if look := o.LookPath; look != nil {
		if _, err := look("claude"); err == nil {
			if err := o.Runner.Run(ctx, "claude", "setup-token"); err != nil {
				o.Prompter.Printf("  claude setup-token did not complete: %v", err)
				o.Prompter.Printf("  You can paste a token made elsewhere.")
			}
		} else {
			o.Prompter.Printf("  claude is not installed on the host.")
			o.Prompter.Printf("  Install it with: brew install claude-code")
			o.Prompter.Printf("  or paste a token made elsewhere.")
		}
	}
	token, err := o.Prompter.Secret("  Token (hidden): ")
	if err != nil {
		return err
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return errors.New("no token entered")
	}
	if strings.ContainsAny(token, "\r\n") {
		return errors.New("token contains a newline")
	}
	if !strings.HasPrefix(token, "sk-ant-oat01-") {
		o.Prompter.Printf("  warning: the token does not look like a Claude Code token (expected sk-ant-oat01-...); saving it anyway.")
	}
	if err := secrets.Set(o.Paths.SecretsFile(), claudeKey, token); err != nil {
		return err
	}
	o.Prompter.Printf("  ✓ saved %s to %s (mode 0600)", claudeKey, o.Paths.SecretsFile())
	if err := SeedClaude(o.Paths.HomeSeedDir(), o.Permissive); err != nil {
		return fmt.Errorf("seeding Claude settings: %w", err)
	}
	return nil
}

func defaultLookPath(name string) (string, error) { return exec.LookPath(name) }
