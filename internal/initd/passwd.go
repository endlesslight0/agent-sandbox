package initd

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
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
// unless one with that id exists: the image's own entries win, and a
// restarted sandbox's _init adds nothing twice. A name already used by
// another id gets a disambiguated one, so the session uid still has a name.
func addSessionUser(passwd, group string, uid int, u SessionUser, shell string) error {
	if name, err := freeName(passwd, u.Name, uid); err != nil {
		return err
	} else if name != "" {
		if err := appendEntry(passwd, uid, fmt.Sprintf("%s:x:%d:%d:%s:%s:%s", name, uid, u.GID, u.Name, u.Home, shell)); err != nil {
			return err
		}
	}
	if gname, err := freeName(group, u.Name, u.GID); err != nil {
		return err
	} else if gname != "" {
		return appendEntry(group, u.GID, fmt.Sprintf("%s:x:%d:", gname, u.GID))
	}
	return nil
}

// freeName returns name if id has no entry yet and no other id owns the name,
// name-<id> if another id does, and "" when id is already listed.
func freeName(path, name string, id int) (string, error) {
	b, err := readNoFollow(path)
	if err != nil {
		return "", err
	}
	taken := false
	for l := range strings.SplitSeq(string(b), "\n") {
		f := strings.Split(l, ":")
		if len(f) < 3 {
			continue
		}
		if f[2] == strconv.Itoa(id) {
			return "", nil
		}
		if f[0] == name {
			taken = true
		}
	}
	if taken {
		alt := fmt.Sprintf("%s-%d", name, id)
		if len(alt) > 32 {
			alt = alt[:32]
		}
		return alt, nil
	}
	return name, nil
}

// readNoFollow reads path without following a symlink: a mounted or linked
// passwd is never used.
func readNoFollow(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(f)
}

// appendEntry appends line to an /etc/passwd-style file. A symlinked or
// read-only file is skipped: naming the user is best effort and must not
// fail a start that worked before.
func appendEntry(path string, id int, line string) error {
	b, err := readNoFollow(path)
	if err != nil {
		return err
	}
	if len(b) > 0 && b[len(b)-1] != '\n' {
		line = "\n" + line
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|syscall.O_NOFOLLOW, 0)
	if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.EROFS) || errors.Is(err, syscall.EACCES) {
		return nil
	}
	if err != nil {
		return err
	}
	if _, err := f.WriteString(line + "\n"); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}
