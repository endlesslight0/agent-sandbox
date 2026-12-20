package doctor

import "testing"

func TestBlocking(t *testing.T) {
	checks := []Check{
		{Name: "macOS", Status: OK},
		{Name: "container", Status: Fail, Fix: "brew install container"},
		{Name: "container service", Status: Fail},
		{Name: "kernel", Status: Fail},
		{Name: "base image", Status: Warn},
		{Name: "secrets.env", Status: Warn},
	}
	failures, stopped := Blocking(checks)
	if !stopped {
		t.Error("service failure not reported")
	}
	if len(failures) != 1 || failures[0].Name != "container" {
		t.Errorf("failures = %+v", failures)
	}
	if failures, stopped := Blocking([]Check{{Name: "macOS", Status: OK}}); len(failures) != 0 || stopped {
		t.Errorf("ok checks blocked: %+v %v", failures, stopped)
	}
}

// The kernel suppression does not depend on the service row coming first.
func TestBlockingIgnoresCheckOrder(t *testing.T) {
	failures, stopped := Blocking([]Check{
		{Name: "kernel", Status: Fail},
		{Name: "container service", Status: Fail},
	})
	if !stopped || len(failures) != 0 {
		t.Errorf("kernel before service: failures = %+v, stopped = %v", failures, stopped)
	}
	// With the service running, a missing kernel blocks.
	failures, _ = Blocking([]Check{{Name: "kernel", Status: Fail}, {Name: "container service", Status: OK}})
	if len(failures) != 1 || failures[0].Name != "kernel" {
		t.Errorf("running service: failures = %+v", failures)
	}
}
