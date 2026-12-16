//go:build darwin

package app

import (
	"context"
	"testing"
	"time"

	"k8c.io/agent-sandbox/internal/paths"
)

// The bin-stage lock serializes staging/pruning with container creation, so
// a second invocation cannot acquire it and prune a staged directory between
// the first invocation's staging and container run.
func TestLockBinStageSerializesInvocations(t *testing.T) {
	e := &env{paths: paths.Paths{DataDir: t.TempDir()}}
	unlock, err := e.lockBinStage(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	acquired := make(chan func(), 1)
	go func() {
		u, err := e.lockBinStage(context.Background())
		if err != nil {
			t.Errorf("second lockBinStage: %v", err)
			return
		}
		acquired <- u
	}()
	select {
	case u := <-acquired:
		u()
		unlock()
		t.Fatal("second invocation acquired the bin-stage lock while the first held it")
	case <-time.After(100 * time.Millisecond):
	}
	unlock()
	select {
	case u := <-acquired:
		u()
	case <-time.After(2 * time.Second):
		t.Fatal("second invocation did not acquire the bin-stage lock after release")
	}
}
