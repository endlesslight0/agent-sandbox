package applecontainer

import (
	"fmt"
	"io"
	"os"
	"path/filepath"

	"k8c.io/agent-sandbox/internal/engine"
	"k8c.io/agent-sandbox/internal/fspath"
)

// This file writes to the host: Lower (lower.go) only returns the staged
// copies, so it stays pure and golden-testable.

// PrepareStaged materializes Lower's staged copies. It clears the
// container's staging directory first, so stale files from an earlier
// container with the same name can never be mounted into this one.
func PrepareStaged(dataDir, container string, staged []Staged) error {
	if err := engine.CheckStagedName(container); err != nil {
		return err
	}
	root := engine.StagedDir(dataDir, container)
	if err := os.RemoveAll(root); err != nil {
		return err
	}
	if len(staged) == 0 {
		return nil
	}
	for _, st := range staged {
		if !fspath.Within(st.Path, root) {
			return fmt.Errorf("staging path %s escapes %s", st.Path, root)
		}
		// Open once and look at the descriptor: the source may lie in a
		// directory another sandbox can write, so nothing may be checked by
		// path and then opened again. openStagedSource refuses a symlink
		// anywhere in the path (O_NOFOLLOW_ANY on macOS, a component-wise
		// walk elsewhere) and never blocks on a FIFO.
		in, err := openStagedSource(st.Src)
		if err != nil {
			return fmt.Errorf("staged mount source %s: %w", st.Src, err)
		}
		fi, err := in.Stat()
		if err != nil {
			_ = in.Close()
			return err
		}
		if !fi.Mode().IsRegular() {
			_ = in.Close()
			return fmt.Errorf("staged mount source %s is not a regular file", st.Src)
		}
		if err := os.MkdirAll(filepath.Dir(st.Path), 0o700); err != nil {
			_ = in.Close()
			return err
		}
		out, err := os.OpenFile(st.Path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, fi.Mode().Perm())
		if err != nil {
			_ = in.Close()
			return err
		}
		if _, err := io.Copy(out, in); err != nil {
			_ = out.Close()
			_ = in.Close()
			return err
		}
		if err := out.Close(); err != nil {
			_ = in.Close()
			return err
		}
		if err := in.Close(); err != nil {
			return err
		}
	}
	return nil
}
