package setup

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"

	"github.com/BurntSushi/toml"

	"k8c.io/agent-sandbox/internal/config"
	"k8c.io/agent-sandbox/internal/hostfs"
	"k8c.io/agent-sandbox/internal/paths"
)

// globalConfigHeader is written when setup creates the global config.
const globalConfigHeader = `# agent-sandbox global configuration (spec 3.1).
# Every key is documented in README.md.`

// ConfigEdit asks for one top-level key in the global config. Value is a TOML
// literal, for example `["claude"]` or `"allowlist"`. Remove deletes the key.
type ConfigEdit struct {
	Key    string
	Value  string
	Remove bool
	// RemoveDefaultYes makes the removal confirmation default to Yes: for a
	// choice the user just made explicitly (the "none" agent).
	RemoveDefaultYes bool
}

// EditGlobalConfig applies edits to p.GlobalConfig(): it creates the file
// when needed, appends missing top-level keys, and asks before replacing or
// removing a different existing value. It refuses ambiguous layouts (a
// multiline value or several lines for the key) and never reformats unrelated
// lines. The result must parse and validate as a global config before it is
// written atomically. It returns the keys it applied.
func EditGlobalConfig(p paths.Paths, edits []ConfigEdit, pr Prompter) ([]string, error) {
	applied, write, err := planGlobalConfig(p, edits, pr)
	if err != nil || len(applied) == 0 {
		return nil, err
	}
	return applied, write()
}

// planGlobalConfig is EditGlobalConfig without the write: it asks every
// question and returns the keys that will be applied and the function that
// validates and writes them. A caller that must do work only once the user
// has agreed (StoreStep's migration) asks first and writes after.
func planGlobalConfig(p paths.Paths, edits []ConfigEdit, pr Prompter) ([]string, func() error, error) {
	path := p.GlobalConfig()
	lines, _, err := readConfigLines(path)
	if err != nil {
		return nil, nil, err
	}
	var applied []string
	for _, edit := range edits {
		if edit.Key == "" || strings.ContainsAny(edit.Key, "=\"' \t\r\n") {
			return nil, nil, fmt.Errorf("invalid config key %q", edit.Key)
		}
		text := joinConfigLines(lines)
		current, err := decodeConfigMap(text)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", path, err)
		}
		cur, present := current[edit.Key]
		if edit.Remove {
			if !present {
				continue
			}
		} else {
			if edit.Value == "" {
				return nil, nil, fmt.Errorf("empty value for %q", edit.Key)
			}
			want, err := decodeConfigValue(edit.Key, edit.Value)
			if err != nil {
				return nil, nil, fmt.Errorf("value for %q: %w", edit.Key, err)
			}
			if present && reflect.DeepEqual(cur, want) {
				continue
			}
		}

		idx, lineErr := findTopLevelLine(lines, edit.Key, present)
		if lineErr != nil {
			return nil, nil, fmt.Errorf("%s: %w; edit the line by hand", path, lineErr)
		}
		if present && idx < 0 {
			return nil, nil, fmt.Errorf("%s: %q is set but has no single top-level line; edit it by hand", path, edit.Key)
		}
		if idx < 0 {
			lines = appendConfigLine(lines, edit.Key, edit.Value)
			applied = append(applied, edit.Key)
			continue
		}

		oldLine := strings.TrimSpace(lines[idx])
		if edit.Remove {
			ok, err := pr.Confirm(fmt.Sprintf("Remove the line %s from %s?", oldLine, path), edit.RemoveDefaultYes)
			if err != nil {
				return nil, nil, err
			}
			if !ok {
				continue
			}
			lines = removeConfigLine(lines, idx)
			applied = append(applied, edit.Key)
			continue
		}
		newLine := edit.Key + " = " + edit.Value
		if _, _, comment, ok := splitConfigAssignment(oldLine); ok && comment != "" {
			newLine += " " + comment
		}
		ok, err := pr.Confirm(fmt.Sprintf("Replace the line %s with %s in %s?", oldLine, newLine, path), false)
		if err != nil {
			return nil, nil, err
		}
		if !ok {
			continue
		}
		lines[idx] = newLine
		applied = append(applied, edit.Key)
	}
	if len(applied) == 0 {
		return nil, func() error { return nil }, nil
	}
	text := joinConfigLines(lines)
	return applied, func() error { return writeGlobalConfig(p, text) }, nil
}

func readConfigLines(path string) ([]string, bool, error) {
	dir := filepath.Dir(path)
	if fi, err := os.Lstat(dir); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return nil, false, fmt.Errorf("%s is a symlink; refusing to write the global config through it", dir)
	}
	fi, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return strings.Split(globalConfigHeader, "\n"), false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, false, fmt.Errorf("%s is a symlink; refusing to write it", path)
	}
	if !fi.Mode().IsRegular() {
		return nil, false, fmt.Errorf("%s is not a regular file", path)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, false, err
	}
	return splitConfigLines(string(b)), true, nil
}

func splitConfigLines(text string) []string {
	text = strings.TrimSuffix(text, "\n")
	if text == "" {
		return nil
	}
	return strings.Split(text, "\n")
}

func joinConfigLines(lines []string) string {
	for len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) == 0 {
		return ""
	}
	return strings.Join(lines, "\n") + "\n"
}

func decodeConfigMap(text string) (map[string]any, error) {
	m := map[string]any{}
	if _, err := toml.Decode(text, &m); err != nil {
		return nil, err
	}
	return m, nil
}

func decodeConfigValue(key, value string) (any, error) {
	m, err := decodeConfigMap(key + " = " + value)
	if err != nil {
		return nil, err
	}
	v, ok := m[key]
	if !ok {
		return nil, errors.New("missing value")
	}
	return v, nil
}

// topLevelEnd is the index of the first table header: keys after it belong
// to a table, not to the top level.
func topLevelEnd(lines []string) int {
	for i, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line), "[") {
			return i
		}
	}
	return len(lines)
}

func findTopLevelLine(lines []string, key string, present bool) (int, error) {
	end := topLevelEnd(lines)
	found := -1
	for i := 0; i < end; i++ {
		k, value, _, ok := splitConfigAssignment(lines[i])
		if !ok || k != key {
			continue
		}
		if !singleLineValue(value) {
			return -1, fmt.Errorf("the value of %q spans several lines at line %d", key, i+1)
		}
		if found >= 0 {
			return -1, fmt.Errorf("%q appears more than once (lines %d and %d)", key, found+1, i+1)
		}
		found = i
	}
	return found, nil
}

// splitConfigAssignment parses `key = value # comment`. It returns ok=false
// for blank lines, comments and table headers.
func splitConfigAssignment(line string) (key, value, comment string, ok bool) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "[") {
		return "", "", "", false
	}
	eq := indexOutsideStrings(line, '=')
	if eq < 0 {
		return "", "", "", false
	}
	key = strings.TrimSpace(line[:eq])
	key = strings.Trim(key, `"'`)
	if key == "" {
		return "", "", "", false
	}
	rest := line[eq+1:]
	hash := indexOutsideStrings(rest, '#')
	if hash >= 0 {
		comment = strings.TrimSpace(rest[hash:])
		rest = rest[:hash]
	}
	return key, strings.TrimSpace(rest), comment, true
}

// singleLineValue rejects values that continue on later lines.
func singleLineValue(v string) bool {
	if strings.Contains(v, `"""`) || strings.Contains(v, "'''") {
		return false
	}
	depth := 0
	var quote rune
	escaped := false
	for _, r := range v {
		if quote != 0 {
			if escaped {
				escaped = false
				continue
			}
			if quote == '"' && r == '\\' {
				escaped = true
				continue
			}
			if r == quote {
				quote = 0
			}
			continue
		}
		switch r {
		case '"', '\'':
			quote = r
		case '[', '{':
			depth++
		case ']', '}':
			depth--
			if depth < 0 {
				return false
			}
		}
	}
	return depth == 0 && quote == 0
}

// indexOutsideStrings finds ch outside single- and double-quoted strings.
func indexOutsideStrings(s string, ch byte) int {
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if quote == '"' && c == '\\' {
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '"', '\'':
			quote = c
		case ch:
			return i
		}
	}
	return -1
}

func appendConfigLine(lines []string, key, value string) []string {
	end := topLevelEnd(lines)
	insert := end
	for insert > 0 && strings.TrimSpace(lines[insert-1]) == "" {
		insert--
	}
	block := []string{key + " = " + value}
	switch {
	case end < len(lines):
		block = append(block, "")
	case insert > 0 && strings.HasPrefix(strings.TrimSpace(lines[insert-1]), "#"):
		block = append([]string{""}, block...)
	}
	out := make([]string, 0, len(lines)+len(block))
	out = append(out, lines[:insert]...)
	out = append(out, block...)
	out = append(out, lines[end:]...)
	return out
}

func removeConfigLine(lines []string, idx int) []string {
	out := append([]string{}, lines[:idx]...)
	out = append(out, lines[idx+1:]...)
	if idx > 0 && idx < len(out) && strings.TrimSpace(out[idx]) == "" && strings.TrimSpace(out[idx-1]) == "" {
		out = append(out[:idx], out[idx+1:]...)
	}
	return out
}

func writeGlobalConfig(p paths.Paths, text string) error {
	path := p.GlobalConfig()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	mode := fs.FileMode(0o600)
	if fi, err := os.Stat(path); err == nil {
		mode = fi.Mode().Perm()
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".config-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.WriteString(text); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if _, err := config.Load(tmp.Name(), "", validationEnv(p)); err != nil {
		return fmt.Errorf("refusing to write %s: %w", path, err)
	}
	return os.Rename(tmp.Name(), path)
}

// hostMountPoint finds a path's volume; tests replace it.
var hostMountPoint = hostfs.MountPoint

// ConfigEnv is the host context for loading and validating config outside
// a project: the one definition setup, doctor and a run (which adds
// ProjectRoot) share, so one global file validates the same everywhere.
func ConfigEnv(p paths.Paths) config.Env {
	return config.Env{
		Home:       p.Home,
		ConfigHome: p.ConfigHome,
		DataHome:   p.DataHome,
		XDGRuntime: p.XDGRuntime,
		DataDir:    p.DataDir,
		PathDirs:   filepath.SplitList(os.Getenv("PATH")),
		MountPoint: hostMountPoint,
	}
}

// validationEnv is the host context a candidate global config is validated
// with. It has no ProjectRoot: the global file applies to every project, and
// each run validates it again with its own project.
func validationEnv(p paths.Paths) config.Env { return ConfigEnv(p) }
