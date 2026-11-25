package config

import (
	"fmt"
	"os"
	"regexp"
	"strings"
)

// EnvVar is one name=value line from an env file.
type EnvVar struct {
	Name  string
	Value string
	Line  int
}

var envNameRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// CheckEnvName accepts the names podman's --env-file accepts.
func CheckEnvName(name string) error {
	if !envNameRE.MatchString(name) {
		return fmt.Errorf("%q is not a valid environment variable name", name)
	}
	return nil
}

// ReadEnvFile reads an env file after CheckSecrets. Values are preserved
// exactly (leading/trailing spaces and '=' inside them); only a trailing
// \r is stripped. Comments and blank lines are ignored. Bad names fail with
// the line number and name, never the value.
func ReadEnvFile(path string) ([]EnvVar, error) {
	present, err := CheckSecrets(path)
	if err != nil {
		return nil, err
	}
	if !present {
		return nil, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var vars []EnvVar
	for i, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSuffix(line, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq < 0 {
			return nil, fmt.Errorf("%s:%d: line has no '='", path, i+1)
		}
		name := strings.TrimSpace(line[:eq])
		if err := CheckEnvName(name); err != nil {
			return nil, fmt.Errorf("%s:%d: %w", path, i+1, err)
		}
		vars = append(vars, EnvVar{Name: name, Value: line[eq+1:], Line: i + 1})
	}
	return vars, nil
}
