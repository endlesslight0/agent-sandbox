package app

import (
	"bytes"
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"

	"k8c.io/agent-sandbox/internal/config"
	"k8c.io/agent-sandbox/internal/credstore"
	"k8c.io/agent-sandbox/internal/credstore/credstoretest"
	"k8c.io/agent-sandbox/internal/mounts"
	"k8c.io/agent-sandbox/internal/paths"
	"k8c.io/agent-sandbox/internal/project"

	"github.com/google/go-cmp/cmp"
)

// scriptPrompter answers prompts from a script and records them. Secret
// answers are marked so a test can check values are never read visibly.
type scriptPrompter struct {
	answers []string // "secret:" prefix: must be asked with Secret
	prompts []string
}

func (s *scriptPrompter) next(kind, prompt string) (string, error) {
	s.prompts = append(s.prompts, kind+" "+prompt)
	if len(s.answers) == 0 {
		return "", errors.New("unexpected prompt: " + prompt)
	}
	a := s.answers[0]
	s.answers = s.answers[1:]
	secret := strings.HasPrefix(a, "secret:")
	if secret != (kind == "secret") {
		return "", errors.New("prompt kind mismatch at " + prompt)
	}
	return strings.TrimPrefix(a, "secret:"), nil
}

func (s *scriptPrompter) Line(p string) (string, error)   { return s.next("line", p) }
func (s *scriptPrompter) Secret(p string) (string, error) { return s.next("secret", p) }

func memStore() *credstore.Store { return &credstore.Store{B: &credstoretest.Mem{}} }

func TestLoginPreset(t *testing.T) {
	st := memStore()
	p := &scriptPrompter{answers: []string{
		"secret: sk-ant-oat01-x ", // CLAUDE_CODE_OAUTH_TOKEN, trimmed
		"secret:",                 // ANTHROPIC_API_KEY skipped
		"EXTRA_FLAG",              // additional variable
		"secret:1",
		"HOME", // reserved: refused, asked again
		"",     // done
	}}
	var out bytes.Buffer
	if err := login(context.Background(), st, LoginOptions{Name: "claude"}, p, nil, &out); err != nil {
		t.Fatalf("login: %v (prompts %q)", err, p.prompts)
	}
	got, err := st.Get(context.Background(), "claude")
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(map[string]string{"CLAUDE_CODE_OAUTH_TOKEN": "sk-ant-oat01-x", "EXTRA_FLAG": "1"}, got); diff != "" {
		t.Errorf("profile (-want +got):\n%s", diff)
	}
	if !strings.Contains(out.String(), "reserved") || !strings.Contains(out.String(), "saved profile claude") {
		t.Errorf("output %q", out.String())
	}
	if strings.Contains(out.String(), "sk-ant") {
		t.Errorf("output leaks a value: %q", out.String())
	}
}

func TestLoginReplaceConfirmation(t *testing.T) {
	st := memStore()
	ctx := context.Background()
	if err := st.Set(ctx, "work", map[string]string{"OLD": "1"}); err != nil {
		t.Fatal(err)
	}
	// --yes skips the question.
	p := &scriptPrompter{answers: []string{"X", "secret:1", ""}}
	if err := login(ctx, st, LoginOptions{Name: "work", Yes: true}, p, nil, &bytes.Buffer{}); err != nil {
		t.Fatalf("--yes: %v (prompts %q)", err, p.prompts)
	}
	if err := st.Set(ctx, "work", map[string]string{"OLD": "1"}); err != nil {
		t.Fatal(err)
	}
	p = &scriptPrompter{answers: []string{"n"}}
	if err := login(ctx, st, LoginOptions{Name: "work"}, p, nil, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "nothing changed") {
		t.Errorf("declined replace: %v", err)
	}
	p = &scriptPrompter{answers: []string{"y", "NEW", "secret:2", ""}}
	var out bytes.Buffer
	if err := login(ctx, st, LoginOptions{Name: "work"}, p, nil, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(p.prompts[0], "OLD") || !strings.Contains(out.String(), "replaced profile work") {
		t.Errorf("prompts %q, output %q", p.prompts, out.String())
	}
	got, _ := st.Get(ctx, "work")
	if diff := cmp.Diff(map[string]string{"NEW": "2"}, got); diff != "" {
		t.Errorf("profile (-want +got):\n%s", diff)
	}
}

func TestLoginNeedsAValue(t *testing.T) {
	st := memStore()
	p := &scriptPrompter{answers: []string{"secret:", "secret:", "secret:", ""}}
	if err := login(context.Background(), st, LoginOptions{Preset: "opencode"}, p, nil, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "nothing saved") {
		t.Errorf("empty login: %v", err)
	}
	if ok, _, _ := st.Exists(context.Background(), "opencode"); ok {
		t.Error("empty profile saved")
	}
}

func TestLoginNonInteractive(t *testing.T) {
	st := memStore()
	in := strings.NewReader("# comment\n\nOPENAI_API_KEY = sk-o \nK=a=b\n")
	if err := login(context.Background(), st, LoginOptions{Name: "ci"}, nil, in, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	got, _ := st.Get(context.Background(), "ci")
	if diff := cmp.Diff(map[string]string{"OPENAI_API_KEY": "sk-o", "K": "a=b"}, got); diff != "" {
		t.Errorf("profile (-want +got):\n%s", diff)
	}
	// Replacing without a terminal needs --yes.
	err := login(context.Background(), st, LoginOptions{Name: "ci"}, nil, strings.NewReader("OPENAI_API_KEY=sk-new\n"), &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "pass --yes") || strings.Contains(err.Error(), "sk-") {
		t.Errorf("replace without --yes: %v", err)
	}
	if got, _ := st.Get(context.Background(), "ci"); got["OPENAI_API_KEY"] != "sk-o" {
		t.Error("profile replaced without --yes")
	}
	if err := login(context.Background(), st, LoginOptions{Name: "ci", Yes: true}, nil, strings.NewReader("OPENAI_API_KEY=sk-new\n"), &bytes.Buffer{}); err != nil {
		t.Fatalf("replace with --yes: %v", err)
	}
	if got, _ := st.Get(context.Background(), "ci"); got["OPENAI_API_KEY"] != "sk-new" {
		t.Errorf("profile after --yes: %v", got)
	}
	for _, tc := range []struct{ in, want string }{
		{"novalue\n", "line 1: want KEY=VALUE"},
		{"A=1\nA=2\n", "line 2: A is set twice"},
		{"PATH=x\n", "reserved"},
		{"", "nothing saved"},
		{"K=\n", "empty value"},
	} {
		err := login(context.Background(), memStore(), LoginOptions{Name: "ci"}, nil, strings.NewReader(tc.in), &bytes.Buffer{})
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%q: %v, want %q", tc.in, err, tc.want)
		}
	}
}

func TestResolveLogin(t *testing.T) {
	for _, tc := range []struct {
		o          LoginOptions
		name, pres string
		err        string
	}{
		{o: LoginOptions{Name: "claude"}, name: "claude", pres: "claude"},
		{o: LoginOptions{Preset: "opencode"}, name: "opencode", pres: "opencode"},
		{o: LoginOptions{Name: "work", Preset: "claude"}, name: "work", pres: "claude"},
		{o: LoginOptions{Name: "work"}, name: "work"},
		{o: LoginOptions{}, err: "name a profile"},
		{o: LoginOptions{Preset: "codex"}, err: "unknown preset"},
		{o: LoginOptions{Name: "Bad Name"}, err: "invalid profile name"},
	} {
		name, p, err := resolveLogin(tc.o)
		if tc.err != "" {
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Errorf("%+v: %v, want %q", tc.o, err, tc.err)
			}
			continue
		}
		pres := ""
		if p != nil {
			pres = p.Name
		}
		if err != nil || name != tc.name || pres != tc.pres {
			t.Errorf("%+v = %q, %q, %v", tc.o, name, pres, err)
		}
	}
}

func TestListProfiles(t *testing.T) {
	st := memStore()
	ctx := context.Background()
	var out bytes.Buffer
	if err := listProfiles(ctx, st, &out); err != nil || !strings.Contains(out.String(), "no profiles") {
		t.Errorf("empty: %v, %q", err, out.String())
	}
	_ = st.Set(ctx, "claude", map[string]string{"ANTHROPIC_API_KEY": "secret-value"})
	out.Reset()
	if err := listProfiles(ctx, st, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "claude") || !strings.Contains(out.String(), "ANTHROPIC_API_KEY") || strings.Contains(out.String(), "secret-value") {
		t.Errorf("list %q", out.String())
	}
}

func TestSessionProfile(t *testing.T) {
	cfg := config.Config{Profile: "claude"}
	if got := sessionProfile(RunOptions{}, cfg); got != "claude" {
		t.Errorf("config profile = %q", got)
	}
	if got := sessionProfile(RunOptions{Profile: "work", ProfileSet: true}, cfg); got != "work" {
		t.Errorf("flag profile = %q", got)
	}
	if got := sessionProfile(RunOptions{ProfileSet: true}, cfg); got != "" {
		t.Errorf("--profile= = %q, want none", got)
	}
}

func TestLoadProfile(t *testing.T) {
	st := memStore()
	_ = st.Set(context.Background(), "claude", map[string]string{"ANTHROPIC_API_KEY": "v"})
	opened := 0
	e := &env{openStore: func() (*credstore.Store, error) { opened++; return st, nil }}
	if env, err := e.loadProfile(context.Background(), ""); env != nil || err != nil || opened != 0 {
		t.Errorf("no profile: %v, %v, opened %d", env, err, opened)
	}
	env, err := e.loadProfile(context.Background(), "claude")
	if err != nil || env["ANTHROPIC_API_KEY"] != "v" {
		t.Errorf("claude: %v, %v", env, err)
	}
	if _, err := e.loadProfile(context.Background(), "missing"); !errors.Is(err, credstore.ErrNotFound) {
		t.Errorf("missing: %v", err)
	}
	e.openStore = func() (*credstore.Store, error) { return nil, errors.New("no D-Bus") }
	if _, err := e.loadProfile(context.Background(), "claude"); err == nil || !strings.Contains(err.Error(), "no D-Bus") {
		t.Errorf("unavailable: %v", err)
	}
}

// Profile values reach the session only through the exec CLI's environment;
// the exec argv names the keys (key-only --env KEY) and never holds a value.
func TestProfileSessionEnvDelivery(t *testing.T) {
	root := t.TempDir()
	e := &env{cwd: root, paths: paths.Paths{Home: "/home/u", DataDir: t.TempDir()}}
	rs := &runState{
		cfg: config.Defaults(), proj: project.Project{Root: root, ID: "p-1"},
		container: "asb-p-1-default", uid: 1000, gid: 1000,
		command:    []string{"claude"},
		profileEnv: map[string]string{"ANTHROPIC_API_KEY": "sk-secret", "OPENAI_API_KEY": "sk-other"},
	}
	args := e.buildExecArgv(rs, mounts.Plan{}, root, nil)
	for _, k := range []string{"ANTHROPIC_API_KEY", "OPENAI_API_KEY"} {
		i := slices.Index(args, k)
		if i < 1 || args[i-1] != "--env" {
			t.Errorf("exec argv lacks key-only --env %s: %q", k, args)
		}
	}
	for _, a := range args {
		if strings.Contains(a, "sk-") {
			t.Errorf("exec argv holds a value: %q", args)
		}
	}
	sb := e.newSandbox(rs)
	if diff := cmp.Diff([]string{"ANTHROPIC_API_KEY=sk-secret", "OPENAI_API_KEY=sk-other"}, sb.Stdio.Env); diff != "" {
		t.Errorf("session Stdio.Env (-want +got):\n%s", diff)
	}
	rs.profileEnv = nil
	if sb := e.newSandbox(rs); len(sb.Stdio.Env) != 0 {
		t.Errorf("no profile: Stdio.Env = %q", sb.Stdio.Env)
	}
}

type nopWriteCloser struct{ bytes.Buffer }

func (*nopWriteCloser) Close() error { return nil }

// With stdin on a terminal, login prompts with hidden input even when stderr
// is redirected: prompts then go to the controlling terminal, and without
// one login refuses rather than read the terminal with echo on.
func TestPromptWriter(t *testing.T) {
	var stderr bytes.Buffer
	never := func() (io.WriteCloser, error) { t.Error("opened the terminal although stderr is one"); return nil, nil }
	w, closeW, err := promptWriter(true, &stderr, never)
	if err != nil || w != io.Writer(&stderr) {
		t.Fatalf("stderr TTY: %v, %v", w, err)
	}
	closeW()

	tty := &nopWriteCloser{}
	w, closeW, err = promptWriter(false, &stderr, func() (io.WriteCloser, error) { return tty, nil })
	if err != nil || w != io.Writer(tty) {
		t.Fatalf("stderr redirected: %v, %v", w, err)
	}
	closeW()

	_, _, err = promptWriter(false, &stderr, func() (io.WriteCloser, error) { return nil, errors.New("no tty") })
	if err == nil || !strings.Contains(err.Error(), "pipe KEY=VALUE lines") {
		t.Errorf("no terminal: %v, want a refusal", err)
	}
}
