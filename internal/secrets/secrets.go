// Package secrets is the only writer of agent-sandbox's secrets.env
// (spec 13.3). It never returns or logs values; names are enough for the CLI
// and doctor.
package secrets

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Keys returns the key names in path, in file order. A missing file has no
// keys. Values are never returned.
func Keys(path string) ([]string, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var keys []string
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, _, ok := strings.Cut(line, "=")
		if ok && k != "" {
			keys = append(keys, k)
		}
	}
	return keys, nil
}

// Get returns the value of key in path. It refuses a symlink or a file that
// is not regular. The value is returned to the caller only; it must never be
// printed or logged.
func Get(path, key string) (string, error) {
	if err := checkKey(key); err != nil {
		return "", err
	}
	fi, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("%s is a symlink", path)
	}
	if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("%s is not a regular file", path)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if ok && k == key {
			return v, nil
		}
	}
	return "", fmt.Errorf("%s is not set in %s", key, path)
}

// Set adds or replaces key=value. Other lines and comments are kept, an
// existing key is replaced in place (duplicates are dropped), and the file is
// written atomically with mode 0600. It refuses symlinks for the file or its
// immediate directory, and newlines or '=' in the key.
func Set(path, key, value string) error {
	if err := checkKey(key); err != nil {
		return err
	}
	if strings.ContainsAny(value, "\r\n") {
		return errors.New("secret value contains a newline")
	}
	return update(path, func(lines []string) []string {
		var out []string
		replaced := false
		for _, line := range lines {
			k, _, ok := strings.Cut(line, "=")
			if ok && k == key {
				if replaced {
					continue
				}
				out = append(out, key+"="+value)
				replaced = true
				continue
			}
			out = append(out, line)
		}
		if !replaced {
			out = append(out, key+"="+value)
		}
		return out
	})
}

// Remove deletes key's line. A missing file or key is not an error.
func Remove(path, key string) error {
	if err := checkKey(key); err != nil {
		return err
	}
	if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return update(path, func(lines []string) []string {
		var out []string
		for _, line := range lines {
			if k, _, ok := strings.Cut(line, "="); ok && k == key {
				continue
			}
			out = append(out, line)
		}
		return out
	})
}

func checkKey(key string) error {
	if key == "" {
		return errors.New("empty secret key")
	}
	if strings.ContainsAny(key, "=\r\n") {
		return fmt.Errorf("secret key %q contains '=' or a newline", key)
	}
	return nil
}

// update reads path (which may be missing), edits its lines and writes it
// atomically. It refuses a symlinked file or immediate directory.
func update(path string, edit func([]string) []string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if fi, err := os.Lstat(dir); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s is a symlink; refusing to write secrets through it", dir)
	}
	if fi, err := os.Lstat(path); err == nil {
		switch {
		case fi.Mode()&os.ModeSymlink != 0:
			return fmt.Errorf("%s is a symlink; refusing to write secrets through it", path)
		case fi.IsDir():
			return fmt.Errorf("%s is a directory", path)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}

	var lines []string
	if b, err := os.ReadFile(path); err == nil {
		lines = strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
		if len(lines) == 1 && lines[0] == "" {
			lines = nil
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	lines = edit(lines)
	var b strings.Builder
	for _, line := range lines {
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return writeAtomic(path, []byte(b.String()))
}

func writeAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".secrets-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
