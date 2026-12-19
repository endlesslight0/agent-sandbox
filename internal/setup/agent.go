package setup

import (
	"context"
	"fmt"
	"strings"
)

// AgentStep is setup step 7 (spec 13.2): choose the default agent and offer allowlist
// mode. It edits only the one line it must, asks before replacing a
// different value, and never adds permission flags (the home seed does that).
func AgentStep(ctx context.Context, o Options) error {
	choice, err := o.Prompter.Choose("Which agent should `agent-sandbox` start by default?",
		[]string{"claude", "opencode", "none (start a bash shell)"})
	if err != nil {
		return err
	}
	var applied []string
	switch choice {
	case 0, 1:
		cmd := "claude"
		if choice == 1 {
			cmd = "opencode"
		}
		changed, err := EditGlobalConfig(o.Paths, []ConfigEdit{{Key: "command", Value: `["` + cmd + `"]`}}, o.Prompter)
		if err != nil {
			return err
		}
		applied = append(applied, changed...)
	case 2:
		changed, err := EditGlobalConfig(o.Paths, []ConfigEdit{{Key: "command", Remove: true, RemoveDefaultYes: true}}, o.Prompter)
		if err != nil {
			return err
		}
		applied = append(applied, changed...)
	default:
		return fmt.Errorf("unknown agent choice %d", choice)
	}
	allow, err := o.Prompter.Confirm("Set network = \"allowlist\" as the global default? (recommended)", true)
	if err != nil {
		return err
	}
	if allow {
		changed, err := EditGlobalConfig(o.Paths, []ConfigEdit{{Key: "network", Value: `"allowlist"`}}, o.Prompter)
		if err != nil {
			return err
		}
		applied = append(applied, changed...)
	}
	if len(applied) > 0 {
		o.Summary.Add("Global config: "+o.Paths.GlobalConfig()+" ("+strings.Join(applied, ", ")+")",
			"edit those lines back, or delete "+o.Paths.GlobalConfig())
	}
	return nil
}
