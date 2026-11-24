package setup

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// MergeJSONFile deep-merges incoming into the JSON object at path and writes
// it atomically. Existing keys not named by incoming are kept; maps merge
// recursively, other values (including arrays) are replaced. It refuses a
// symlinked file or immediate directory.
func MergeJSONFile(path string, incoming map[string]any) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if fi, err := os.Lstat(dir); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s is a symlink; refusing to write the seed through it", dir)
	}
	existing := map[string]any{}
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%s is a symlink; refusing to write the seed through it", path)
		}
		if fi.IsDir() {
			return fmt.Errorf("%s is a directory", path)
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(b, &existing); err != nil {
			return fmt.Errorf("parsing %s: %w", path, err)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	b, err := json.MarshalIndent(mergeMaps(existing, incoming), "", "  ")
	if err != nil {
		return err
	}
	return writeSeedAtomic(path, append(b, '\n'))
}

func mergeMaps(dst, src map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range dst {
		out[k] = v
	}
	for k, v := range src {
		sm, ok := v.(map[string]any)
		if !ok {
			out[k] = v
			continue
		}
		dm, _ := out[k].(map[string]any)
		out[k] = mergeMaps(dm, sm)
	}
	return out
}

func writeSeedAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".seed-*")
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
