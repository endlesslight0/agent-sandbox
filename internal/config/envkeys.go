package config

import (
	"slices"
	"strings"
)

// wrapperPassEnv are the host environment variables every session receives by
// bare name (--env NAME): the wrapper passes them through from the host.
// Wrapper-passed keys are reserved so config env and secrets cannot set them.
var wrapperPassEnv = []string{"TERM", "COLORTERM", "LANG", "ZELLIJ"}

// wrapperFixedEnv are the K=V defaults the wrapper always sets for sessions:
// anti-telemetry settings so agents do not wait on blocked endpoints
// (spec 3.1). Their keys are reserved too.
var wrapperFixedEnv = []string{"DISABLE_TELEMETRY=1", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1"}

// PassEnvKeys returns the host environment names sessions receive by bare
// name, in argv order.
func PassEnvKeys() []string { return slices.Clone(wrapperPassEnv) }

// SessionEnvDefaults returns the wrapper's fixed K=V session env entries, in
// argv order.
func SessionEnvDefaults() []string { return slices.Clone(wrapperFixedEnv) }

// SessionDefaultKey reports whether key is one of the wrapper's pass-through
// or fixed session env keys, which caller-provided env must not override.
func SessionDefaultKey(key string) bool {
	if slices.Contains(wrapperPassEnv, key) {
		return true
	}
	for _, kv := range wrapperFixedEnv {
		if k, _, _ := strings.Cut(kv, "="); k == key {
			return true
		}
	}
	return false
}
