package scan

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"

	"k8c.io/agent-sandbox/internal/flock"
	"k8c.io/agent-sandbox/internal/fspath"
)

// Baseline is the protected-file state the user last accepted. Findings
// records that a comparison against it reported a change: deleting the
// findings file after reviewing is how the user accepts the current state,
// and the next startup then snapshots it as the new baseline.
type Baseline struct {
	Files    map[string]FileState `json:"files"`
	Findings bool                 `json:"findings"`
}

// BaselinePath is where a project's root persisted protected-file baseline
// lives. It sits next to the findings, so `prune state` removes it too. Root
// and ro-mode baselines written by earlier versions keep this path.
func BaselinePath(dataDir, projectID string) string {
	return filepath.Join(StatesDir(dataDir), projectID, "case-baseline")
}

// TreeBaselinePath is where the mounted tree's persisted protected-file
// baseline lives. The project root uses BaselinePath (compatible with
// existing ro-mode baselines); every other tree (a worktree) gets its own
// file keyed by its absolute path, not by the sandbox name.
func TreeBaselinePath(dataDir, projectID, root, tree string) string {
	root = fspath.Canonical(filepath.Clean(root))
	tree = fspath.Canonical(filepath.Clean(tree))
	if tree == root {
		return BaselinePath(dataDir, projectID)
	}
	sum := sha256.Sum256([]byte(tree))
	return filepath.Join(StatesDir(dataDir), projectID, "case-baseline-"+hex.EncodeToString(sum[:])[:16])
}

// MergePresent returns baseline with the currently present protected files
// that the baseline did not know yet added. Old keys stay so deletions are
// still reported, and an existing entry is never overwritten.
func MergePresent(baseline, current map[string]FileState) (map[string]FileState, bool) {
	out := maps.Clone(baseline)
	if out == nil {
		out = map[string]FileState{}
	}
	changed := false
	for p, st := range current {
		if _, ok := out[p]; !ok {
			out[p] = st
			changed = true
		}
	}
	return out, changed
}

// LockState takes the per-project lock that serializes findings and baseline
// updates across concurrent sessions of one project.
func LockState(statePath string) (func(), error) {
	return flock.Lock(statePath + ".lock")
}

// LoadBaseline reads a persisted baseline; a missing file has none. A plain
// map (the format before the findings marker) is accepted as a clean
// baseline.
func LoadBaseline(path string) (*Baseline, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var env Baseline
	if err := json.Unmarshal(b, &env); err == nil && env.Files != nil {
		return &env, nil
	}
	var files map[string]FileState
	if err := json.Unmarshal(b, &files); err != nil {
		return nil, err
	}
	return &Baseline{Files: files}, nil
}

// AcceptAfterReview reports whether the user deleted the findings file after
// a run that reported a protected-file change. Then the current files become
// the new baseline. A baseline saved by a clean session stays in place, so a
// change made after that session (by a background process, another session
// or the host) is still reported.
func AcceptAfterReview(b *Baseline, findingsExist bool) bool {
	return b != nil && b.Findings && !findingsExist
}

// SaveBaseline writes the baseline atomically with mode 0600.
func SaveBaseline(path string, baseline Baseline) error {
	b, err := json.Marshal(baseline)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	// A unique temp file per writer: parallel invocations of one project
	// save the same baseline, and a fixed .tmp name makes the loser's rename
	// fail with ENOENT.
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(b); err != nil {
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
