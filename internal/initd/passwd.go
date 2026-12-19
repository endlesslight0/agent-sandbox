package initd

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// SessionUser names the session uid in the guest. Apple container starts
// processes with no passwd entry for the host uid (podman's
// --userns=keep-id adds one on Linux), so id, bash's prompt and tools that
// look up the user fail; _init adds the host user's name, gid and home.
type SessionUser struct {
	Name string
	GID  int
	Home string
}

// userNameRE is a portable user name: letters, digits, '_', '.', '-', not
// starting with '-' or '.', at most 32 characters (macOS short names fit).
var userNameRE = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,31}$`)

func (u SessionUser) Validate() error {
	if !userNameRE.MatchString(u.Name) {
		return fmt.Errorf("--user-name %q: want letters, digits, '_', '.' or '-', at most 32", u.Name)
	}
	if u.GID <= 0 || u.GID == NobodyID || u.GID == ProxyID {
		return fmt.Errorf("--gid %d: want the host user's gid", u.GID)
	}
	if !filepath.IsAbs(u.Home) || filepath.Clean(u.Home) != u.Home || strings.ContainsAny(u.Home, ":\n") {
		return fmt.Errorf("--home %q: want a clean absolute path without ':'", u.Home)
	}
	return nil
}

// addSessionUser appends a passwd entry for uid, and a group for the gid,
// unless one with that id or name exists: the image's own entries win, and
// a restarted sandbox's _init adds nothing twice.
func addSessionUser(passwd, group string, uid int, u SessionUser, shell string) error {
	entry := fmt.Sprintf("%s:x:%d:%d:%s:%s:%s", u.Name, uid, u.GID, u.Name, u.Home, shell)
	if err := appendEntry(passwd, u.Name, uid, entry); err != nil {
		return err
	}
	return appendEntry(group, u.Name, u.GID, fmt.Sprintf("%s:x:%d:", u.Name, u.GID))
}

// appendEntry appends line to an /etc/passwd-style file unless an entry
// already has name (field 1) or id (field 3).
func appendEntry(path, name string, id int, line string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	for l := range strings.SplitSeq(string(b), "\n") {
		f := strings.Split(l, ":")
		if len(f) >= 3 && (f[0] == name || f[2] == strconv.Itoa(id)) {
			return nil
		}
	}
	if len(b) > 0 && b[len(b)-1] != '\n' {
		line = "\n" + line
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(line + "\n"); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}
