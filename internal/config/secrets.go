package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
)

// SecretsModeError reports an existing secrets.env with a mode other than
// 0600, so doctor can show the chmod fix rather than a generic setup hint.
type SecretsModeError struct {
	Path string
	Mode fs.FileMode
}

func (e *SecretsModeError) Error() string {
	return fmt.Sprintf("%s: mode %04o, must be 0600; run: chmod 600 %s", e.Path, e.Mode, e.Path)
}

// CheckSecrets reports whether the secrets env file exists (spec 3.2). It
// refuses a symlink or other non-regular file (os.Lstat, like the secrets
// store's Get/Set) and a mode other than exactly 0600.
func CheckSecrets(path string) (bool, error) {
	fi, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !fi.Mode().IsRegular() {
		return false, fmt.Errorf("%s: not a regular file", path)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		return false, &SecretsModeError{Path: path, Mode: perm}
	}
	return true, nil
}
