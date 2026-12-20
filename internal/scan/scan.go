// Package scan looks for files the host would run that a session may have
// planted (spec 7): nested .git entries (their config and hooks run when
// host git or a shell prompt touches the directory) and deny-list paths that
// are not protected read-only in the running sandbox.
package scan

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"k8c.io/agent-sandbox/internal/fspath"
	"k8c.io/agent-sandbox/internal/hostfs"
	"k8c.io/agent-sandbox/internal/hostgit"
)

// Finding is one path the user should inspect.
type Finding struct {
	Path   string // absolute
	Reason string
}

// ExternalFile is a protected host file outside Root whose guest path is
// overlaid read-only by a guest file bind: worktree admin files, or a
// read-only file inside an external read-write directory mount.
type ExternalFile struct {
	Path  string // host path, absolute
	Guest string // guest path where the bind is applied; "" means Path
}

// Input describes what to scan.
type Input struct {
	Root       string          // the mounted tree, a real path
	RootHadGit bool            // <Root>/.git existed when the sandbox started
	GitDir     string          // the protected top-level git dir, "" if none
	Deny       []string        // deny-list entries, root-relative
	External   []ExternalFile  // protected files outside Root (worktree admin, config file binds)
	Overlaid   map[string]bool // absolute paths overlaid read-only in the sandbox
	// CaseInsensitive matches each deny-list component case-insensitively,
	// so a planted ".ENVRC" is found next to an overlaid ".envrc" (spec 12.6).
	CaseInsensitive bool
}

const (
	reasonNestedGit       = "nested .git: git run here on the host uses its config and hooks"
	reasonUnprotected     = "deny-list path not protected read-only in the running sandbox"
	reasonSymlinkParent   = "deny-list path is reached through a symlink; host tools follow it"
	reasonExternalSymlink = "protected host file is reached through a symlink; host tools follow it"
)

// skipDirs are not descended into (spec 7).
var skipDirs = []string{"node_modules", "vendor"}

// Scan walks the tree without following symlinks and returns the findings,
// sorted by path.
func Scan(in Input) []Finding {
	found := map[string]string{}
	topGit := filepath.Join(in.Root, ".git")
	_ = filepath.WalkDir(in.Root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			// An unreadable directory could hide a nested .git.
			found[p] = reasonUnscannedPrefix + err.Error()
			if d != nil && d.IsDir() && p != in.Root {
				return filepath.SkipDir
			}
			return nil
		}
		if p == in.Root {
			return nil
		}
		name := d.Name()
		isGit := name == ".git" || (in.CaseInsensitive && strings.EqualFold(name, ".git"))
		if isGit {
			top := isExpectedTopGit(p, in.Root, topGit, in.CaseInsensitive, in.RootHadGit)
			switch {
			case top:
			case filepath.Dir(p) != in.Root && d.Type().IsRegular() && pointsInto(p, in.GitDir):
				// A submodule or worktree .git file into the protected git
				// dir. Only nested ones: a top-level entry that is not the
				// expected one (a distinct .GIT) is reported (spec 7).
			default:
				found[p] = reasonNestedGit
			}
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() && slices.Contains(skipDirs, name) {
			return filepath.SkipDir
		}
		return nil
	})
	rootDir, rootErr := hostfs.OpenDirTrusted(in.Root)
	if rootErr == nil {
		defer func() { _ = rootDir.Close() }()
	} else if len(in.Deny) > 0 {
		// Without the pinned root no deny-list path can be checked: say so
		// rather than report a clean tree.
		unscanned(found, in.Root, rootErr)
	}
	for _, rel := range in.Deny {
		orig := filepath.Join(in.Root, rel)
		candidates := denyCandidates(in.Root, rel, in.CaseInsensitive)
		seen := map[string]bool{}
		var seenIDs []hostfs.FileID
		for _, p := range candidates {
			if seen[p] {
				continue
			}
			seen[p] = true
			if rootDir == nil {
				continue
			}
			relPath, err := filepath.Rel(in.Root, p)
			if err != nil {
				continue
			}
			info, err := rootDir.StatRel(relPath)
			if err != nil {
				// The walk already reports an unreadable ancestor; a
				// listable but unsearchable parent it does not see.
				if !underUnscanned(found, in.Root, p) {
					unscanned(found, p, err)
				}
				continue
			}
			if info.ParentSymlink != "" {
				if _, ok := found[p]; !ok {
					found[p] = reasonSymlinkParent
				}
				if _, ok := found[orig]; !ok {
					found[orig] = reasonSymlinkParent
				}
				continue
			}
			if !info.Exists() {
				continue
			}
			duplicate := false
			for _, prev := range seenIDs {
				if prev == info.ID {
					duplicate = true
					break
				}
			}
			if duplicate {
				continue
			}
			seenIDs = append(seenIDs, info.ID)
			if overlayCovers(in.Overlaid, p, info, in.CaseInsensitive) {
				continue
			}
			if _, ok := found[p]; !ok {
				found[p] = reasonUnprotected
			}
		}
	}
	for _, ex := range in.External {
		if ex.Path == "" {
			continue
		}
		p := filepath.Clean(ex.Path)
		info, err := hostfs.StatAbsNoFollow(p)
		if err != nil {
			// Outside the walked tree: nothing else would report it.
			unscanned(found, p, err)
			continue
		}
		if info.ParentSymlink != "" {
			if _, ok := found[p]; !ok {
				found[p] = reasonExternalSymlink
			}
			continue
		}
		if !info.Exists() {
			continue
		}
		guest := ex.Guest
		if guest == "" {
			guest = p
		}
		if overlayCovers(in.Overlaid, guest, hostfs.StatInfo{}, in.CaseInsensitive) || overlayCovers(in.Overlaid, p, info, in.CaseInsensitive) {
			continue
		}
		if _, ok := found[p]; !ok {
			found[p] = reasonUnprotected
		}
	}
	out := make([]Finding, 0, len(found))
	for p, r := range found {
		out = append(out, Finding{Path: p, Reason: r})
	}
	slices.SortFunc(out, func(a, b Finding) int { return strings.Compare(a.Path, b.Path) })
	return out
}

const reasonUnscannedPrefix = "could not be scanned: "

// unscanned records that p could not be checked, unless p already has a
// finding: a protected path the scan cannot look at is never treated as
// clean (spec 7).
func unscanned(found map[string]string, p string, err error) {
	if _, ok := found[p]; !ok {
		found[p] = reasonUnscannedPrefix + err.Error()
	}
}

// underUnscanned reports whether an ancestor of p below root (or root itself)
// was already reported as unscanned by the walk.
func underUnscanned(found map[string]string, root, p string) bool {
	for d := filepath.Dir(p); ; d = filepath.Dir(d) {
		if r, ok := found[d]; ok && strings.HasPrefix(r, reasonUnscannedPrefix) {
			return true
		}
		if d == root || !fspath.Within(d, root) || d == filepath.Dir(d) {
			return false
		}
	}
}

// denyCandidates returns the case-folded on-disk spellings of rel (when
// caseInsensitive), followed by the exact configured spelling. The exact
// spelling is always included, even when folding fails or finds nothing: a
// failed fold must not silently disable the deny-list check. It comes last so
// that on a case-insensitive filesystem the actual dentry name is reported
// first; the caller dedupes by path and file identity.
func denyCandidates(root, rel string, caseInsensitive bool) []string {
	var out []string
	if caseInsensitive {
		out = foldPaths(root, rel)
	}
	return append(out, filepath.Join(root, rel))
}

// foldPaths returns every existing path under root whose components match
// rel case-insensitively. On a case-sensitive filesystem distinct-case
// siblings (.envrc and .ENVRC) can coexist, and both must be checked. Every
// step enumerates and descends through pinned no-follow directory descriptors.
// It is best-effort discovery: it returns nothing on a failed enumeration and
// stops the walk on an unreadable directory, but denyCandidates keeps the
// exact configured spelling in the check either way.
func foldPaths(root, rel string) []string {
	comps, err := hostfs.RelComponents(rel)
	if err != nil {
		return nil
	}
	rootDir, err := hostfs.OpenDirTrusted(root)
	if err != nil {
		return nil
	}
	defer func() { _ = rootDir.Close() }()
	var out []string
	var walk func(d *hostfs.Dir, path string, i int)
	walk = func(d *hostfs.Dir, path string, i int) {
		names, err := d.Names()
		if err != nil {
			return
		}
		for _, name := range names {
			if !strings.EqualFold(name, comps[i]) {
				continue
			}
			info, err := d.StatInfo(name)
			if err != nil || !info.Exists() {
				continue
			}
			p := filepath.Join(path, name)
			if i == len(comps)-1 {
				out = append(out, p)
				continue
			}
			if info.Kind == hostfs.KindSymlink {
				// Do not enter the symlink target, but keep the in-tree
				// deny path candidate so Scan reports that component as a
				// symlinked parent rather than silently treating it absent.
				rest := append([]string{p}, comps[i+1:]...)
				out = append(out, filepath.Join(rest...))
				continue
			}
			if info.Kind != hostfs.KindDir {
				continue
			}
			child, err := d.OpenDir(name)
			if err != nil {
				continue
			}
			walk(child, p, i+1)
			_ = child.Close()
		}
	}
	walk(rootDir, rootDir.Path(), 0)
	return out
}

// overlayCovers reports whether any overlay path protects p. Overlay keys may
// use a different case spelling of the same file on a case-insensitive
// volume, or the case-folded spelling when the overlay was created from the
// deny-list path while the on-disk dentry has another case. File identity
// (same device and inode, looked up without following symlinks) is
// authoritative when both paths exist, so distinct-case siblings on a
// case-sensitive filesystem are not treated as covered by each other. info is
// p's no-follow stat result when already known (KindMissing to look it up).
func overlayCovers(overlaid map[string]bool, p string, info hostfs.StatInfo, caseInsensitive bool) bool {
	if len(overlaid) == 0 {
		return false
	}
	cleanP := filepath.Clean(p)
	if overlaid[p] || overlaid[cleanP] {
		return true
	}
	if !caseInsensitive {
		return false
	}
	if !info.Exists() {
		var err error
		info, err = hostfs.StatAbsNoFollow(cleanP)
		if err != nil || !info.Exists() {
			return false
		}
	}
	for o := range overlaid {
		oi, err := hostfs.StatAbsNoFollow(o)
		exists := err == nil && oi.Exists()
		if strings.EqualFold(filepath.Clean(o), cleanP) {
			// The overlay protects p only when both spellings exist and
			// refer to the same inode. A missing overlay key does not cover
			// a distinct case sibling on a case-sensitive filesystem.
			if exists && oi.ID == info.ID {
				return true
			}
			continue
		}
		if exists && oi.ID == info.ID {
			return true
		}
	}
	return false
}

// isExpectedTopGit reports whether p is the project's expected top-level git
// entry. A differently cased top-level entry (.GIT) is accepted only when the
// filesystem really maps it to the same directory entry as .git (a
// case-insensitive alias). A sole .GIT on a case-sensitive filesystem, even
// with the case-insensitive opt-in, and a .GIT beside a distinct .git are not
// the expected repository and are reported. The root is opened with a
// no-follow final component and the entries are compared through pinned
// descriptor identities.
func isExpectedTopGit(p, root, topGit string, caseInsensitive, rootHadGit bool) bool {
	if !rootHadGit {
		return false
	}
	if p == topGit {
		return true
	}
	if !caseInsensitive || filepath.Dir(p) != root || !strings.EqualFold(filepath.Base(p), ".git") {
		return false
	}
	d, err := hostfs.OpenDirTrusted(root)
	if err != nil {
		return false
	}
	defer func() { _ = d.Close() }()
	pi, err := d.StatRel(filepath.Base(p))
	if err != nil || !pi.Exists() {
		return false
	}
	ti, err := d.StatRel(filepath.Base(topGit))
	if err != nil || !ti.Exists() {
		return false
	}
	return pi.ID == ti.ID
}

// pointsInto reports whether the .git file at p points into gitDir.
func pointsInto(p, gitDir string) bool {
	if gitDir == "" {
		return false
	}
	target, err := hostgit.ReadGitFile(p)
	if err != nil {
		return false
	}
	return fspath.Within(fspath.Canonical(fspath.Real(target)), fspath.Canonical(fspath.Real(gitDir)))
}

// StatesDir holds one state dir per project, named by project ID.
func StatesDir(dataDir string) string { return filepath.Join(dataDir, "state") }

// StatePath is where a project's findings are recorded.
func StatePath(dataDir, projectID string) string {
	return filepath.Join(StatesDir(dataDir), projectID, "findings")
}

// Load reads recorded findings; a missing file has none.
func Load(path string) ([]Finding, error) {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	var out []Finding
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		p, reason, _ := strings.Cut(sc.Text(), "\t")
		if p != "" {
			out = append(out, Finding{Path: p, Reason: reason})
		}
	}
	return out, sc.Err()
}

// StillPresent keeps the findings whose path still exists.
func StillPresent(fs []Finding) []Finding {
	var out []Finding
	for _, f := range fs {
		if _, err := os.Lstat(f.Path); err == nil {
			out = append(out, f)
		}
	}
	return out
}

// Merge combines recorded and new findings, dropping paths that no longer
// exist. Findings stay until the user removes the path or the state file:
// a planted .envrc is overlaid read-only in the next sandbox and would not
// be reported again, but the host would still run it.
func Merge(recorded, current []Finding) []Finding {
	byPath := map[string]Finding{}
	for _, f := range StillPresent(recorded) {
		byPath[f.Path] = f
	}
	for _, f := range current {
		byPath[f.Path] = f
	}
	out := make([]Finding, 0, len(byPath))
	for _, f := range byPath {
		out = append(out, f)
	}
	slices.SortFunc(out, func(a, b Finding) int { return strings.Compare(a.Path, b.Path) })
	return out
}

// Save records findings; with none, the state file is removed.
func Save(path string, fs []Finding) error {
	if len(fs) == 0 {
		err := os.Remove(path)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	var b strings.Builder
	for _, f := range fs {
		fmt.Fprintf(&b, "%s\t%s\n", f.Path, f.Reason)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(b.String()), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Warning renders findings for the terminal.
func Warning(fs []Finding, statePath string) string {
	var b strings.Builder
	b.WriteString("agent-sandbox: WARNING: the sandbox left files the host may run. Inspect or delete them before cd-ing there, committing, or opening the project in an editor:\n")
	for _, f := range fs {
		fmt.Fprintf(&b, "  %s\n      %s\n", f.Path, f.Reason)
	}
	fmt.Fprintf(&b, "Once reviewed, fix or delete the paths. Deleting %s clears the findings and accepts the current protected-file state; other findings may reappear while their path exists. With --strict, agent-sandbox refuses to start while findings remain.\n", statePath)
	return b.String()
}
