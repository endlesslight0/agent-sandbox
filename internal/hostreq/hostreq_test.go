package hostreq

import "testing"

func TestParse(t *testing.T) {
	tests := []struct {
		in       string
		maj, min int
		ok       bool
	}{
		{"26.7.3", 26, 7, true},
		{"Version 26.7.3 (Build 25G342)", 26, 7, true},
		{"1.8.0", 1, 8, true},
		{"2", 2, 0, true},
		{"2.beta", 0, 0, false},
		{"1.-3", 0, 0, false},
		{"", 0, 0, false},
		{"unknown", 0, 0, false},
	}
	for _, tt := range tests {
		maj, min, ok := Parse(tt.in)
		if maj != tt.maj || min != tt.min || ok != tt.ok {
			t.Errorf("Parse(%q) = %d, %d, %v; want %d, %d, %v", tt.in, maj, min, ok, tt.maj, tt.min, tt.ok)
		}
	}
}

func TestRequirements(t *testing.T) {
	for v, want := range map[string]bool{"26.0": true, "26": true, "Version 27.1 (Build x)": true, "15.7": false, "": false} {
		if got := MacOSOK(v); got != want {
			t.Errorf("MacOSOK(%q) = %v, want %v", v, got, want)
		}
	}
	for v, want := range map[string]bool{MinContainer: true, "1.7.1": false, "1.7.0": false, "2": true, "1.6.2": false, "1": false, "2.beta": false, "": false} {
		if got := ContainerOK(v); got != want {
			t.Errorf("ContainerOK(%q) = %v, want %v", v, got, want)
		}
	}
}
