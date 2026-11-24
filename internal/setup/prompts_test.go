package setup

import (
	"context"
	"strings"
	"testing"
)

func TestPromptsDoNotHardcodeYesNoSuffix(t *testing.T) {
	p := testPaths(t)
	pr := &fakePrompter{confirms: []bool{true, false, false}}
	if err := Run(context.Background(), Options{
		Paths: p, Prompter: pr, Runner: &fakeRunner{},
		LookPath: func(string) (string, error) { return "", nil },
	}); err != nil {
		t.Fatal(err)
	}
	for _, q := range pr.prompts {
		if strings.Contains(q, "[Y/n]") || strings.Contains(q, "[y/N]") {
			t.Errorf("prompt hardcodes the terminal suffix: %q", q)
		}
	}
}
