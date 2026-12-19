package setup

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

const claudeKey = "CLAUDE_CODE_OAUTH_TOKEN"

// ClaudeStep is setup step 5 (spec 13.2): the Claude subscription token
// and the home seed. With an
// existing key it asks keep/replace/remove first. It never echoes a token.
func ClaudeStep(ctx context.Context, o Options) error {
	o = withDefaultStore(o)
	if o.Capture == nil {
		o.Capture = ExecCapture{}
	}
	keys, err := o.Store.Keys(ctx)
	if err != nil {
		return err
	}
	if hasKey(keys, claudeKey) {
		o.Prompter.Printf("%s: set", claudeKey)
		choice, err := o.Prompter.Choose("Keep, replace or remove it?", []string{"Keep", "Replace", "Remove"})
		if err != nil {
			return err
		}
		switch choice {
		case 0:
			if err := SeedClaude(o.Paths.HomeSeedDir(), o.Permissive); err != nil {
				return err
			}
			o.Summary.Add("Claude home seed: "+o.Paths.HomeSeedDir(),
				"delete "+o.Paths.HomeSeedDir()+"; existing sandboxes keep their homes")
			return nil
		case 2:
			if err := o.Store.Remove(ctx, claudeKey); err != nil {
				return err
			}
			o.Prompter.Printf("removed %s", claudeKey)
			return nil
		}
	} else {
		ok, err := o.Prompter.Confirm("Set up Claude?", true)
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
	var captured string
	if look := o.LookPath; look != nil {
		if _, err := look("claude"); err == nil {
			o.Prompter.Printf("  Opening the browser for claude setup-token...")
			o.Prompter.Printf("  Sign in there. If a code is shown, paste it here and press Enter.")
			o.Prompter.Printf("  The tool's output is captured, not shown; only a sign-in link is printed.")
			captureCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
			stdout, stderr, err := o.Capture.Capture(captureCtx, "claude", "setup-token")
			cancel()
			if err != nil {
				o.Prompter.Printf("  claude setup-token did not complete: %v", err)
			}
			if token, ok := extractToken(stdout, stderr); ok {
				captured = token
				o.Prompter.Printf("  ✓ captured the token without displaying it.")
			} else {
				o.Prompter.Printf("  claude setup-token did not return a token.")
			}
		} else {
			o.Prompter.Printf("  claude is not installed on the host.")
			o.Prompter.Printf("  Install it with: brew install claude-code")
			o.Prompter.Printf("  or paste a token made elsewhere.")
		}
	}
	token := captured
	if token == "" {
		token, err = o.Prompter.Secret("  Paste a token made elsewhere (hidden): ")
		if err != nil {
			return err
		}
	}
	return saveClaudeToken(ctx, o, token)
}

// saveClaudeToken validates a token without echoing it, writes it and seeds
// the home. It is shared by the setup step and re-verification.
func saveClaudeToken(ctx context.Context, o Options, token string) error {
	token = strings.TrimSpace(token)
	if token == "" {
		return errors.New("no token entered")
	}
	if strings.ContainsAny(token, " \t\r\n") {
		return errors.New("token contains whitespace")
	}
	if !strings.HasPrefix(token, "sk-ant-oat01-") {
		o.Prompter.Printf("  warning: the token does not look like a Claude Code token (expected sk-ant-oat01-...); saving it anyway.")
	}
	if err := o.Store.Set(ctx, claudeKey, token); err != nil {
		return err
	}
	o.Prompter.Printf("  ✓ saved %s to %s%s", claudeKey, storeLabel(o), storeModeNote(o))
	o.Summary.Add("Claude token: "+storeLabel(o)+" ("+claudeKey+")", keyUndo(o, claudeKey))
	if err := SeedClaude(o.Paths.HomeSeedDir(), o.Permissive); err != nil {
		return fmt.Errorf("seeding Claude settings: %w", err)
	}
	o.Summary.Add("Claude home seed: "+o.Paths.HomeSeedDir(),
		"delete "+o.Paths.HomeSeedDir()+"; existing sandboxes keep their homes")
	return nil
}

func defaultLookPath(name string) (string, error) { return exec.LookPath(name) }
