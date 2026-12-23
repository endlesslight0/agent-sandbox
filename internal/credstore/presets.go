package credstore

import "slices"

// Var is one variable a preset asks for.
type Var struct {
	Key  string
	Help string
}

// Preset describes the variables an agent reads its credentials from. login
// prompts for each; any may be skipped, but a profile needs at least one.
type Preset struct {
	Name string
	Help string
	Vars []Var
}

// Presets are the built-in login presets (spec 3.6).
var Presets = []Preset{
	{
		Name: "claude",
		Help: "Claude Code reads one of these. For a Claude subscription, run `claude setup-token` on the host and paste the token.",
		Vars: []Var{
			{Key: "CLAUDE_CODE_OAUTH_TOKEN", Help: "long-lived token from `claude setup-token`"},
			{Key: "ANTHROPIC_API_KEY", Help: "Anthropic Console API key"},
		},
	},
	{
		Name: "opencode",
		Help: "opencode reads the key of each provider you use. Providers other than these need their API domain in allow_domains.",
		Vars: []Var{
			{Key: "OPENCODE_API_KEY", Help: "opencode Zen API key from opencode.ai"},
			{Key: "ANTHROPIC_API_KEY", Help: "Anthropic API key"},
			{Key: "OPENAI_API_KEY", Help: "OpenAI API key"},
		},
	},
}

// LookupPreset returns the preset called name.
func LookupPreset(name string) (Preset, bool) {
	i := slices.IndexFunc(Presets, func(p Preset) bool { return p.Name == name })
	if i < 0 {
		return Preset{}, false
	}
	return Presets[i], true
}

// PresetNames returns the preset names in order.
func PresetNames() []string {
	out := make([]string, 0, len(Presets))
	for _, p := range Presets {
		out = append(out, p.Name)
	}
	return out
}
