package initd

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func writeEtc(t *testing.T, passwd, group string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	p, g := filepath.Join(dir, "passwd"), filepath.Join(dir, "group")
	if err := os.WriteFile(p, []byte(passwd), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(g, []byte(group), 0o644); err != nil {
		t.Fatal(err)
	}
	return p, g
}

func readEtc(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

var testUser = SessionUser{Name: "yalok", GID: 20, Home: "/Users/yalok"}

func TestAddSessionUser(t *testing.T) {
	const root = "root:x:0:0:root:/root:/bin/bash\n"
	tests := []struct {
		name                  string
		passwd, group         string
		wantPasswd, wantGroup string
	}{
		{"new user, gid taken", root, "root:x:0:\ngames:x:20:\n",
			root + "yalok:x:502:20:yalok:/Users/yalok:/bin/bash\n", "root:x:0:\ngames:x:20:\n"},
		{"new user and group", root, "root:x:0:\n",
			root + "yalok:x:502:20:yalok:/Users/yalok:/bin/bash\n", "root:x:0:\nyalok:x:20:\n"},
		{"no trailing newline", "root:x:0:0:root:/root:/bin/bash", "root:x:0:",
			root + "yalok:x:502:20:yalok:/Users/yalok:/bin/bash\n", "root:x:0:\nyalok:x:20:\n"},
		{"uid already named", root + "other:x:502:502::/home/other:/bin/sh\n", "root:x:0:\n",
			root + "other:x:502:502::/home/other:/bin/sh\n", "root:x:0:\nyalok:x:20:\n"},
		{"name taken by another uid", root + "yalok:x:1000:1000::/home/yalok:/bin/sh\n", "root:x:0:\nyalok:x:1000:\n",
			root + "yalok:x:1000:1000::/home/yalok:/bin/sh\n" + "yalok-502:x:502:20:yalok:/Users/yalok:/bin/bash\n",
			"root:x:0:\nyalok:x:1000:\nyalok-20:x:20:\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, g := writeEtc(t, tt.passwd, tt.group)
			// _init runs again when a stopped sandbox restarts: no duplicates.
			for range 2 {
				if err := addSessionUser(p, g, 502, testUser, "/bin/bash"); err != nil {
					t.Fatal(err)
				}
			}
			if got := readEtc(t, p); got != tt.wantPasswd {
				t.Errorf("passwd:\n%s\nwant:\n%s", got, tt.wantPasswd)
			}
			if got := readEtc(t, g); got != tt.wantGroup {
				t.Errorf("group:\n%s\nwant:\n%s", got, tt.wantGroup)
			}
			if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != 0o644 {
				t.Errorf("passwd mode = %v, %v", fi.Mode(), err)
			}
		})
	}
}

// Naming the session user is best effort: a symlinked or missing
// /etc/passwd or /etc/group is skipped on the read as on the write, and the
// symlink target is never touched.
func TestAddSessionUserSkipsSymlinkedOrMissingFiles(t *testing.T) {
	const root = "root:x:0:0:root:/root:/bin/bash\n"
	for _, which := range []string{"passwd", "group"} {
		t.Run("symlinked "+which, func(t *testing.T) {
			p, g := writeEtc(t, root, "root:x:0:\n")
			target := filepath.Join(t.TempDir(), "target")
			if err := os.WriteFile(target, []byte("keep\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			link := p
			if which == "group" {
				link = g
			}
			if err := os.Remove(link); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, link); err != nil {
				t.Fatal(err)
			}
			if err := addSessionUser(p, g, 502, testUser, "/bin/bash"); err != nil {
				t.Fatalf("addSessionUser = %v, want skip", err)
			}
			if got := readEtc(t, target); got != "keep\n" {
				t.Errorf("symlink target changed: %q", got)
			}
		})
	}
	t.Run("missing", func(t *testing.T) {
		dir := t.TempDir()
		if err := addSessionUser(filepath.Join(dir, "passwd"), filepath.Join(dir, "group"), 502, testUser, "/bin/bash"); err != nil {
			t.Fatalf("addSessionUser = %v, want skip", err)
		}
	})
}

func TestSkipEtcError(t *testing.T) {
	for _, err := range []error{syscall.ELOOP, syscall.ENOENT, syscall.EACCES, syscall.EROFS,
		&os.PathError{Op: "open", Path: "/etc/passwd", Err: syscall.ELOOP}} {
		if !skipEtcError(err) {
			t.Errorf("skipEtcError(%v) = false", err)
		}
	}
	for _, err := range []error{syscall.EIO, syscall.EISDIR, errors.New("x")} {
		if skipEtcError(err) {
			t.Errorf("skipEtcError(%v) = true", err)
		}
	}
}
