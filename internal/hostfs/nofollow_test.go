package hostfs

import (
	"errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func hostfsTestDir(t *testing.T) string {
	t.Helper()
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestOpenDirTrustedRefusesFinalSymlink(t *testing.T) {
	base := hostfsTestDir(t)
	real := filepath.Join(base, "real")
	if err := os.Mkdir(real, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(real, "f"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	d, err := OpenDirTrusted(real)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	if d.Path() != real {
		t.Errorf("Path = %q, want %q", d.Path(), real)
	}
	if _, err := OpenDirTrusted(link); !errors.Is(err, ErrSymlink) {
		t.Errorf("OpenDirTrusted(symlink) = %v, want ErrSymlink", err)
	}
	if _, err := OpenDirTrusted(filepath.Join(base, "missing")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("OpenDirTrusted(missing) = %v, want not exist", err)
	}
}

func TestDirNamesAndNoFollowStat(t *testing.T) {
	base := hostfsTestDir(t)
	real := filepath.Join(base, "real")
	outside := filepath.Join(base, "outside")
	for _, d := range []string{real, outside} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"b", "a", ".hidden"} {
		if err := os.WriteFile(filepath.Join(real, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(outside, filepath.Join(real, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "secret"), []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	d, err := OpenDirTrusted(real)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	names, err := d.Names()
	if err != nil {
		t.Fatal(err)
	}
	wantNames := []string{".hidden", "a", "b", "link"}
	if !slices.Equal(names, wantNames) {
		t.Errorf("Names = %q, want %q", names, wantNames)
	}
	info, err := d.StatRel("link")
	if err != nil || info.Kind != KindSymlink || !info.Exists() {
		t.Errorf("StatRel(link) = %+v, %v; want symlink", info, err)
	}
	for _, rel := range []string{"link/secret", "missing", "a/b"} {
		info, err := d.StatRel(rel)
		if err != nil || info.Exists() {
			t.Errorf("StatRel(%q) = %+v, %v; want missing", rel, info, err)
		}
		if rel == "link/secret" && info.ParentSymlink == "" {
			t.Errorf("StatRel(%q) = %+v, want a ParentSymlink marker", rel, info)
		}
		if rel != "link/secret" && info.ParentSymlink != "" {
			t.Errorf("StatRel(%q) = %+v, unexpected ParentSymlink", rel, info)
		}
	}
	// Absolute no-follow stat must not traverse a symlinked parent, but
	// reports the intermediate symlink component without following it.
	info, err = StatAbsNoFollow(filepath.Join(real, "link", "secret"))
	if err != nil || info.Exists() || info.ParentSymlink != filepath.Join(real, "link") {
		t.Errorf("StatAbsNoFollow through symlink = %+v, %v; want missing with ParentSymlink %s", info, err, filepath.Join(real, "link"))
	}
	info, err = StatAbsNoFollow(filepath.Join(real, "a"))
	if err != nil || info.Kind != KindFile || !info.Exists() {
		t.Errorf("StatAbsNoFollow(file) = %+v, %v; want regular file", info, err)
	}
}

func TestOpenRegularNoFollow(t *testing.T) {
	base := hostfsTestDir(t)
	real := filepath.Join(base, "real")
	outside := filepath.Join(base, "outside")
	for _, d := range []string{real, outside} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(real, "file"), []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(real, "dir"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(real, "file"), filepath.Join(real, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(real, "parent")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "f"), []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	d, err := OpenDirTrusted(real)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	f, fi, err := d.OpenRegular("file")
	if err != nil || f == nil || fi == nil || !fi.Mode().IsRegular() {
		t.Fatalf("OpenRegular(file) = %v, %v, %v", f, fi, err)
	}
	_ = f.Close()
	for _, rel := range []string{"link", "parent/f", "dir", "missing"} {
		f, fi, err := d.OpenRegular(rel)
		if err != nil || f != nil || fi != nil {
			t.Errorf("OpenRegular(%q) = %v, %v, %v; want nil, nil, nil", rel, f, fi, err)
		}
	}
}

// A Unix-domain socket is a non-regular entry like a FIFO or directory:
// opening it fails with ENXIO, so OpenRegular must skip it rather than fail
// a protected-file snapshot.
func TestOpenRegularSkipsUnixSocket(t *testing.T) {
	// sun_path is 104 bytes on macOS and t.TempDir() is longer there, so
	// bind the socket under a short directory instead of skipping.
	base, err := os.MkdirTemp("/tmp", "hs")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	real := filepath.Join(base, "real")
	if err := os.Mkdir(real, 0o755); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(real, "sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Skipf("Unix sockets are not supported here (path %d bytes): %v", len(sock), err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	d, err := OpenDirTrusted(real)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	f, fi, err := d.OpenRegular("sock")
	if err != nil || f != nil || fi != nil {
		t.Errorf("OpenRegular(socket) = %v, %v, %v; want nil, nil, nil", f, fi, err)
	}
	// A symlink at the socket path is still refused by the no-follow walk.
	if err := os.Remove(sock); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(real, "missing"), sock); err != nil {
		t.Fatal(err)
	}
	f, fi, err = d.OpenRegular("sock")
	if err != nil || f != nil || fi != nil {
		t.Errorf("OpenRegular(symlink) = %v, %v, %v; want nil, nil, nil", f, fi, err)
	}
}

// OpenDirNoFollow walks every component from / without following symlinks, so
// a symlinked ancestor is refused along with a symlinked final component.
func TestOpenDirNoFollowRefusesSymlinkAncestors(t *testing.T) {
	base := hostfsTestDir(t)
	real := filepath.Join(base, "real")
	sub := filepath.Join(real, "sub")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	d, err := OpenDirNoFollow(sub)
	if err != nil {
		t.Fatalf("OpenDirNoFollow(real sub): %v", err)
	}
	_ = d.Close()
	for _, p := range []string{filepath.Join(link, "sub"), link} {
		if d, err := OpenDirNoFollow(p); err == nil {
			_ = d.Close()
			t.Errorf("OpenDirNoFollow(%s) followed a symlink", p)
		} else if !errors.Is(err, ErrSymlink) {
			t.Errorf("OpenDirNoFollow(%s) = %v, want ErrSymlink", p, err)
		}
	}
}

func TestCheckMountTargetRefusesSymlinkAndNonDir(t *testing.T) {
	base := hostfsTestDir(t)
	real := filepath.Join(base, "real")
	outside := filepath.Join(base, "outside")
	for _, d := range []string{real, outside, filepath.Join(real, "sub")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(real, "file"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(real, "link")); err != nil {
		t.Fatal(err)
	}
	if err := CheckMountTarget(real, "sub/new/child"); err != nil {
		t.Errorf("missing target components refused: %v", err)
	}
	for _, rel := range []string{"link", "link/new"} {
		if err := CheckMountTarget(real, rel); err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Errorf("CheckMountTarget(%q) = %v, want symlink refusal", rel, err)
		}
	}
	for _, rel := range []string{"file", "file/child"} {
		if err := CheckMountTarget(real, rel); err == nil || !strings.Contains(err.Error(), "not a directory") {
			t.Errorf("CheckMountTarget(%q) = %v, want not-a-directory refusal", rel, err)
		}
	}
	for _, rel := range []string{"../escape", "/abs"} {
		if err := CheckMountTarget(real, rel); err == nil {
			t.Errorf("CheckMountTarget(%q) = nil, want refusal", rel)
		}
	}
}
