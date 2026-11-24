package fspath

import (
	"errors"
	"fmt"
	"strings"
)

// CheckCaseSensitive refuses dir when it lies on a case-insensitive volume
// and allow is false. On such a volume a write to ".ENVRC" modifies the
// read-only-protected ".envrc" on the host: the file's dentry is the same,
// so the read-only bind does not stop it (verified on macOS APFS; the same
// bypass exists under podman machine). Directories are safe.
//
// detect is injected so the decision is testable everywhere; the app passes
// CaseSensitive.
func CheckCaseSensitive(dirs []string, allow bool, detect func(string) (bool, error)) error {
	for _, dir := range dirs {
		cs, err := detect(dir)
		if err != nil {
			return fmt.Errorf("checking whether %s is on a case-sensitive filesystem: %w", dir, err)
		}
		if cs || allow {
			continue
		}
		return fmt.Errorf("%s is on a case-insensitive filesystem: writing .ENVRC can modify the read-only-protected .envrc on the host, and the agent can plant code the host later runs. Move the project to a case-sensitive volume (diskutil apfs addVolume <container-disk> \"Case-sensitive APFS\" Code) or set allow_case_insensitive_fs = true in %s to detect such changes after each session instead of preventing them", dir, "~/.config/agent-sandbox/config.toml")
	}
	return nil
}

// errNoLetter means no path component could be used for the probe.
var errNoLetter = errors.New("no path component contains a letter")

func hasLetter(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool {
		return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
	}) >= 0
}
