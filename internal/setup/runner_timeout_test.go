package setup

import (
	"context"
	"io"
	"testing"
	"time"
)

// heldOutput is a host command whose own child keeps stdout and stderr open
// after the command itself is killed (a browser helper, a daemonized
// server): sh runs sleep as a child.
var heldOutput = []string{"sh", "-c", "sleep 20; echo done"}

// returnsWithin fails when run takes longer than limit.
func returnsWithin(t *testing.T, name string, limit time.Duration, run func(ctx context.Context)) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	done := make(chan struct{})
	start := time.Now()
	go func() {
		run(ctx)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(limit):
		t.Fatalf("%s outlived its 200ms timeout by more than %v: a grandchild holding the output blocks it", name, limit)
	}
	t.Logf("%s returned after %v", name, time.Since(start))
}

// Spec 13.3/13.4: the setup runners' timeouts are hard bounds, also when
// the command leaves a child holding its output.
func TestSetupRunnersAreBoundedByTheirContext(t *testing.T) {
	returnsWithin(t, "ExecOutput", 5*time.Second, func(ctx context.Context) {
		_, _ = ExecOutput{}.Output(ctx, heldOutput[0], heldOutput[1:]...)
	})
	returnsWithin(t, "ExecCombined", 5*time.Second, func(ctx context.Context) {
		_, _ = ExecCombined{}.CombinedOutput(ctx, nil, heldOutput[0], heldOutput[1:]...)
	})
	returnsWithin(t, "ExecCapture", 5*time.Second, func(ctx context.Context) {
		_, _, _ = ExecCapture{Out: io.Discard}.Capture(ctx, heldOutput[0], heldOutput[1:]...)
	})
}
