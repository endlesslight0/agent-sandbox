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
