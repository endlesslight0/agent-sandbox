package setup

import (
	"context"
	"errors"
	"strings"
	"testing"

	"k8c.io/agent-sandbox/internal/doctor"
)

func TestRuntimeStepStopsOnFailures(t *testing.T) {
	pr := &fakePrompter{}
	err := RuntimeStep(context.Background(), Options{
		Prompter: pr,
		RuntimeFailures: []doctor.Check{
			{Name: "macOS", Status: doctor.Fail, Fix: "Apple container requires macOS on Apple silicon"},
		},
	})
	if err == nil {
		t.Fatal("continued with a failed check")
	}
	if !strings.Contains(pr.out.String(), "macOS") || !strings.Contains(pr.out.String(), "Apple silicon") {
		t.Errorf("failure not shown: %s", pr.out.String())
	}
	if len(pr.confirms) != 0 {
		t.Error("asked a question after a failure")
	}
}

func TestRuntimeStepStartsStoppedService(t *testing.T) {
	p := testPaths(t)
	pr := &fakePrompter{confirms: []bool{true}}
	started := 0
	err := RuntimeStep(context.Background(), Options{
		Paths: p, Prompter: pr, ServiceStopped: true,
		StartService: func(context.Context) error { started++; return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if started != 1 {
		t.Errorf("started = %d", started)
	}
	if len(pr.prompts) != 1 || !strings.Contains(pr.prompts[0], "Start Apple container") {
		t.Errorf("prompts = %q", pr.prompts)
	}
}

func TestRuntimeStepDeclinedOrFailedStart(t *testing.T) {
	t.Run("declined", func(t *testing.T) {
		pr := &fakePrompter{confirms: []bool{false}}
		started := 0
		err := RuntimeStep(context.Background(), Options{
			Prompter: pr, ServiceStopped: true,
			StartService: func(context.Context) error { started++; return nil },
		})
		if err == nil || !strings.Contains(err.Error(), "container system start") {
			t.Errorf("err = %v", err)
		}
		if started != 0 {
			t.Error("started after a decline")
		}
	})
	t.Run("failed", func(t *testing.T) {
		pr := &fakePrompter{confirms: []bool{true}}
		err := RuntimeStep(context.Background(), Options{
			Prompter: pr, ServiceStopped: true,
			StartService: func(context.Context) error { return errors.New("kernel download failed") },
		})
		if err == nil || !strings.Contains(err.Error(), "kernel download failed") {
			t.Errorf("err = %v", err)
		}
	})
}

func TestRuntimeStepRechecksAfterStarting(t *testing.T) {
	pr := &fakePrompter{confirms: []bool{true}}
	rechecked := 0
	err := RuntimeStep(context.Background(), Options{
		Prompter: pr, ServiceStopped: true,
		StartService: func(context.Context) error { return nil },
		RecheckRuntime: func(context.Context) ([]doctor.Check, bool, error) {
			rechecked++
			return []doctor.Check{{Name: "kernel", Status: doctor.Fail, Fix: "container system start"}}, false, nil
		},
	})
	if err == nil || !strings.Contains(err.Error(), "after starting") {
		t.Errorf("err = %v", err)
	}
	if rechecked != 1 {
		t.Errorf("rechecks = %d", rechecked)
	}
}

func TestRuntimeStepReady(t *testing.T) {
	pr := &fakePrompter{}
	if err := RuntimeStep(context.Background(), Options{Prompter: pr}); err != nil {
		t.Fatal(err)
	}
	if len(pr.prompts) != 0 || len(pr.confirms) != 0 {
		t.Error("asked when runtime is ready")
	}
}
