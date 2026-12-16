package scan

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"time"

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

// LockStateContext takes the state lock like LockState, giving up when ctx
// ends: startup cancellation must end the wait, not only a second signal.
func LockStateContext(ctx context.Context, statePath string) (func(), error) {
	return flock.LockContext(ctx, statePath+".lock")
}

// LockStateWithin takes the state lock like LockState, giving up after
// timeout. The post-session scan uses it because the wrapper ignores signals
// while it runs: a lock held by a suspended or hung session must not hang it
// forever. On timeout it returns an error and no unlock function.
func LockStateWithin(statePath string, timeout time.Duration) (func(), error) {
	deadline := time.Now().Add(timeout)
	for {
		unlock, ok, err := flock.TryLock(statePath + ".lock")
		if err != nil {
			return nil, err
		}
		if ok {
			return unlock, nil
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("timed out after %v waiting for the state lock", timeout)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// LoadBaseline reads a persisted baseline; a missing file has none. The
// current object form must have an object-valued files map; malformed object
// shapes are rejected rather than misread as a legacy map. A plain map (the
// format before the findings marker) is accepted only when every key is an
// absolute path.
func LoadBaseline(path string) (*Baseline, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, err
	}
	if raw == nil {
		return nil, errors.New("malformed baseline: not an object")
	}
	_, hasFiles := raw["files"]
	_, hasFindings := raw["findings"]
	if hasFiles || hasFindings {
		if !hasFiles {
			return nil, errors.New("malformed baseline: object form is missing files")
		}
		for k := range raw {
			if k != "files" && k != "findings" {
				return nil, fmt.Errorf("malformed baseline: unknown field %q", k)
			}
		}
		if string(raw["files"]) == "null" {
			return nil, errors.New("malformed baseline: files is null")
		}
		var files map[string]FileState
		if err := json.Unmarshal(raw["files"], &files); err != nil || files == nil {
			if err == nil {
				err = errors.New("not an object")
			}
			return nil, fmt.Errorf("malformed baseline files: %w", err)
		}
		if err := validateFileStates(files); err != nil {
			return nil, err
		}
		env := Baseline{Files: files}
		if rawFindings, ok := raw["findings"]; ok {
			if string(rawFindings) == "null" {
				return nil, errors.New("malformed baseline: findings is null")
			}
			if err := json.Unmarshal(rawFindings, &env.Findings); err != nil {
				return nil, fmt.Errorf("malformed baseline findings: %w", err)
			}
		}
		return &env, nil
	}
	var files map[string]FileState
	if err := json.Unmarshal(b, &files); err != nil {
		return nil, err
	}
	if err := validateFileStates(files); err != nil {
		return nil, err
	}
	return &Baseline{Files: files}, nil
}

func validateFileStates(files map[string]FileState) error {
	for p, st := range files {
		if !filepath.IsAbs(p) {
			return fmt.Errorf("malformed baseline: key %q is not absolute", p)
		}
		if st.Hash == "" {
			return fmt.Errorf("malformed baseline: file %q has no hash", p)
		}
	}
	return nil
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
