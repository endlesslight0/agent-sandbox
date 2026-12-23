// Package credstore keeps credential profiles in the host's keychain (spec
// 3.6): named sets of KEY=VALUE pairs a session gets as environment
// variables. Values reach a session only through the exec CLI's process
// environment, never argv, files or the container config.
package credstore

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"k8c.io/agent-sandbox/internal/config"
)

// ValidateName reports whether name is a valid profile name.
func ValidateName(name string) error {
	return config.CheckProfileName(name)
}

// ValidateEnv checks a profile's variables: at least one, every key a valid
// name that agent-sandbox does not set itself (config.CheckEnvKey, the same
// rule as config env), and every value non-empty without NUL, which a process
// environment cannot carry. Errors never contain values.
func ValidateEnv(env map[string]string) error {
	if len(env) == 0 {
		return errors.New("a profile needs at least one variable")
	}
	var errs []error
	for _, k := range slices.Sorted(maps.Keys(env)) {
		if err := config.CheckEnvKey(k); err != nil {
			errs = append(errs, err)
			continue
		}
		v := env[k]
		switch {
		case v == "":
			errs = append(errs, fmt.Errorf("%s: empty value", k))
		case strings.ContainsRune(v, 0):
			errs = append(errs, fmt.Errorf("%s: the value contains a NUL byte", k))
		}
	}
	return errors.Join(errs...)
}

// Keys returns env's variable names, sorted.
func Keys(env map[string]string) []string {
	return slices.Sorted(maps.Keys(env))
}

// Environ returns env as sorted KEY=VALUE entries for a process environment.
func Environ(env map[string]string) []string {
	out := make([]string, 0, len(env))
	for _, k := range Keys(env) {
		out = append(out, k+"="+env[k])
	}
	return out
}
