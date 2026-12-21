// Package flock takes advisory locks on files.
package flock

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// Lock blocks until it holds an exclusive flock on path, creating the file and
// its directory (mode 0700) if needed. The returned func releases the lock.
func Lock(path string) (func(), error) {
	return lock(path, syscall.LOCK_EX)
}

// LockShared is Lock with a shared flock: any number of shared holders
// together exclude an exclusive one.
func LockShared(path string) (func(), error) {
	return lock(path, syscall.LOCK_SH)
}

// TryLock takes an exclusive flock on path without waiting. ok is false if
// another holder has it; the returned func is then nil.
func TryLock(path string) (unlock func(), ok bool, err error) {
	unlock, err = lock(path, syscall.LOCK_EX|syscall.LOCK_NB)
	if errors.Is(err, syscall.EWOULDBLOCK) {
		return nil, false, nil
	}
	return unlock, err == nil, err
}

// LockContext is Lock, but it gives up when ctx is done: it polls a
// non-blocking lock, so a caller waiting on a startup that may be wedged can
// still be interrupted (Ctrl-C/SIGTERM) instead of blocking forever.
func LockContext(ctx context.Context, path string) (func(), error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("waiting for lock %s: %w", path, err)
		}
		unlock, ok, err := TryLock(path)
		if err != nil {
			return nil, err
		}
		if ok {
			return unlock, nil
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("waiting for lock %s: %w", path, ctx.Err())
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func lock(path string, how int) (func(), error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), how); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("lock %s: %w", path, err)
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}
