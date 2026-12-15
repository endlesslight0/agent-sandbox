package config

import (
	"fmt"
	"os"
	"strings"
)

// EnvVar is one name=value line from an env file.
type EnvVar struct {
	Name  string
	Value string
	Line  int
}

// CheckEnvName accepts the names podman's --env-file and Apple container's
// --env NAME both accept (verified on podman 6.2.1 and container 1.7.1):
// non-empty ASCII names containing only letters, digits, '-', '.', '_' and
// spaces inside (no leading or trailing space). '=', control characters,
// punctuation outside that set and non-ASCII characters are refused as
// unsafe in argv and an environment.
func CheckEnvName(name string) error {
	if name == "" || name[0] == ' ' || name[len(name)-1] == ' ' {
		return fmt.Errorf("%q is not a valid environment variable name", name)
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9',
			c == '-', c == '.', c == '_', c == ' ':
		default:
			return fmt.Errorf("%q is not a valid environment variable name", name)
		}
	}
	return nil
}

// ReadEnvFile reads an env file after CheckSecrets. Values are preserved
// exactly (leading/trailing spaces and '=' inside them); only a trailing
// \r is stripped. Comments and blank lines are ignored. Bad names and
// reserved keys (section 3.1, e.g. HOME or HTTPS_PROXY) fail with the line
// number and name, never the value.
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
		name := line[:eq]
		if err := CheckEnvName(name); err != nil {
			return nil, fmt.Errorf("%s:%d: %w", path, i+1, err)
		}
		if ReservedEnv(name) {
			return nil, fmt.Errorf("%s:%d: %q is reserved; agent-sandbox sets it", path, i+1, name)
		}
		vars = append(vars, EnvVar{Name: name, Value: line[eq+1:], Line: i + 1})
	}
	return vars, nil
}
