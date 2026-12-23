//go:build linux

package app

import (
	"bytes"
	"errors"
	"os"
	"strconv"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// openPTY returns a pseudo-terminal pair (master, slave).
func openPTY(t *testing.T) (*os.File, *os.File) {
	t.Helper()
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("no pty: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if err := unix.IoctlSetPointerInt(int(m.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		t.Skipf("unlockpt: %v", err)
	}
	n, err := unix.IoctlGetInt(int(m.Fd()), unix.TIOCGPTN)
	if err != nil {
		t.Skipf("ptsname: %v", err)
	}
	s, err := os.OpenFile("/dev/pts/"+strconv.Itoa(n), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("open pts: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return m, s
}

func echoOn(t *testing.T, f *os.File) bool {
	t.Helper()
	tio, err := unix.IoctlGetTermios(int(f.Fd()), ioctlGetTermios)
	if err != nil {
		t.Fatal(err)
	}
	return tio.Lflag&unix.ECHO != 0
}

// waitEchoOff waits until Secret has turned echo off, i.e. is reading.
func waitEchoOff(t *testing.T, f *os.File) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); echoOn(t, f); {
		if time.Now().After(deadline) {
			t.Fatal("echo never turned off")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// Secret reads a line with echo off and restores echo afterwards.
func TestSecretRestoresEcho(t *testing.T) {
	m, s := openPTY(t)
	if !echoOn(t, s) {
		t.Fatal("pty starts with echo off")
	}
	p := newTermPrompter(s, &bytes.Buffer{})
	done := make(chan struct{})
	var got string
	var err error
	go func() { got, err = p.Secret("value: "); close(done) }()
	waitEchoOff(t, s)
	if _, werr := m.WriteString("sk-secret\n"); werr != nil {
		t.Fatal(werr)
	}
	<-done
	if err != nil || got != "sk-secret" {
		t.Fatalf("Secret = %q, %v", got, err)
	}
	if !echoOn(t, s) {
		t.Error("echo left off after Secret")
	}
}

// A signal while hidden input waits aborts the login and restores echo,
// including Ctrl-\ and Ctrl-Z, which would otherwise exit or suspend the
// process with echo off.
func TestSecretSignalRestoresEcho(t *testing.T) {
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGQUIT, syscall.SIGTSTP} {
		t.Run(sig.String(), func(t *testing.T) {
			_, s := openPTY(t)
			p := newTermPrompter(s, &bytes.Buffer{})
			done := make(chan error, 1)
			go func() { _, err := p.Secret("value: "); done <- err }()
			waitEchoOff(t, s)
			if err := syscall.Kill(os.Getpid(), sig); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-done:
				if !errors.Is(err, errLoginInterrupted) {
					t.Errorf("Secret = %v, want errLoginInterrupted", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("Secret did not return on the signal")
			}
			if !echoOn(t, s) {
				t.Error("echo left off after the signal")
			}
		})
	}
}
