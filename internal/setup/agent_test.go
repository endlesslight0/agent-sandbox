package setup

import (
	"context"
	"os"
	"strings"
	"testing"

	"k8c.io/agent-sandbox/internal/config"
)

func TestAgentStepWritesCommandAndNetwork(t *testing.T) {
	p := testPaths(t)
	pr := &fakePrompter{confirms: []bool{true}, choices: []int{0}}
	s := &Summary{}
	if err := AgentStep(context.Background(), Options{Paths: p, Prompter: pr, Summary: s}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(p.GlobalConfig())
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`command = ["claude"]`, `network = "allowlist"`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("config lacks %q:\n%s", want, b)
		}
	}
	if _, err := config.Load(p.GlobalConfig(), "", validationEnv(p)); err != nil {
		t.Errorf("config does not validate: %v", err)
	}
	if out := s.Render(); !strings.Contains(out, "Global config") || !strings.Contains(out, "command, network") {
		t.Errorf("summary = %s", out)
	}
}

func TestAgentStepNoneRemovesCommand(t *testing.T) {
	p := testPaths(t)
	writeConfig(t, p, "config-replace-before.toml")
	pr := &fakePrompter{confirms: []bool{true, false}, choices: []int{2}}
	if err := AgentStep(context.Background(), Options{Paths: p, Prompter: pr, Summary: &Summary{}}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p.GlobalConfig())
	if strings.Contains(string(b), "command") {
		t.Errorf("command still present:\n%s", b)
	}
	if !strings.Contains(string(b), `network = "open"`) {
		t.Errorf("network changed:\n%s", b)
	}
}

func TestAgentStepDeclinesNetworkReplace(t *testing.T) {
	p := testPaths(t)
	writeConfig(t, p, "config-replace-before.toml")
	pr := &fakePrompter{confirms: []bool{true, true, false}, choices: []int{1}}
	if err := AgentStep(context.Background(), Options{Paths: p, Prompter: pr, Summary: &Summary{}}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p.GlobalConfig())
	if !strings.Contains(string(b), `command = ["opencode"]`) {
		t.Errorf("command not replaced:\n%s", b)
	}
	if !strings.Contains(string(b), `network = "open"`) {
		t.Errorf("declined network replace still changed:\n%s", b)
	}
}
