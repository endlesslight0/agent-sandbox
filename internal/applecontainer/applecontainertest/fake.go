// Package applecontainertest provides a scriptable fake engine.Runner for
// the Apple container CLI (mirrors internal/podman/podmantest).
package applecontainertest

import (
	"context"
	"io"
	"slices"
	"sync"

	"k8c.io/agent-sandbox/internal/engine"
)

// Result is what the fake returns for one call.
type Result struct {
	Out  string
	Code int
	Err  error
}

// Fake records every call and answers with Handler (zero Result if nil).
type Fake struct {
	Handler func(args []string) Result

	mu         sync.Mutex
	calls      [][]string
	tailLimits []int
	streamEnvs [][]string
}

var _ engine.Runner = (*Fake)(nil)

func (f *Fake) handle(args []string) Result {
	f.mu.Lock()
	f.calls = append(f.calls, slices.Clone(args))
	h := f.Handler
	f.mu.Unlock()
	if h == nil {
		return Result{}
	}
	return h(args)
}

// Output implements engine.Runner.
func (f *Fake) Output(_ context.Context, args ...string) ([]byte, error) {
	r := f.handle(args)
	if r.Err != nil {
		return nil, r.Err
	}
	if r.Code != 0 {
		return []byte(r.Out), &engine.ExitError{Command: "container", Args: args, Code: r.Code, Stderr: r.Out}
	}
	return []byte(r.Out), nil
}

// OutputTail implements engine.Runner: Out is cut to its last max bytes, without
// the leading partial line, as engine.TailBuffer does. The limits passed are
// recorded (TailLimits).
func (f *Fake) OutputTail(_ context.Context, max int, args ...string) ([]byte, error) {
	r := f.handle(args)
	f.mu.Lock()
	f.tailLimits = append(f.tailLimits, max)
	f.mu.Unlock()
	if r.Err != nil {
		return nil, r.Err
	}
	tb := &engine.TailBuffer{Max: max}
	_, _ = tb.Write([]byte(r.Out))
	if r.Code != 0 {
		return tb.Bytes(), &engine.ExitError{Args: args, Code: r.Code, Stderr: r.Out}
	}
	return tb.Bytes(), nil
}

// TailLimits returns the max of every OutputTail call, in order.
func (f *Fake) TailLimits() []int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.tailLimits)
}

// Stream implements engine.Runner; Out is written to stdio.Out.
func (f *Fake) Stream(_ context.Context, s engine.Stdio, args ...string) (int, error) {
	f.mu.Lock()
	f.streamEnvs = append(f.streamEnvs, slices.Clone(s.Env))
	f.mu.Unlock()
	r := f.handle(args)
	if s.Out != nil {
		_, _ = io.WriteString(s.Out, r.Out)
	}
	return r.Code, r.Err
}

// StreamEnvs returns the Stdio.Env of every Stream call, in order.
func (f *Fake) StreamEnvs() [][]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.streamEnvs)
}

// Calls returns all recorded calls.
func (f *Fake) Calls() [][]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

// CallsWith returns the recorded calls whose leading args equal prefix.
func (f *Fake) CallsWith(prefix ...string) [][]string {
	var out [][]string
	for _, c := range f.Calls() {
		if len(c) >= len(prefix) && slices.Equal(c[:len(prefix)], prefix) {
			out = append(out, c)
		}
	}
	return out
}
