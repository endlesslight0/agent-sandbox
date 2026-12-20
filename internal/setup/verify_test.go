package setup

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"k8c.io/agent-sandbox/internal/secrets"
)

const verifySecret = "oc-verify-secret-012345678901234567890123456789"

type fakeResult struct {
	out []byte
	err error
}

type fakeVerifier struct {
	calls   []string
	images  []string
	results map[string][]fakeResult
}

func (f *fakeVerifier) Verify(_ context.Context, agent, image string) ([]byte, error) {
	f.calls = append(f.calls, agent)
	f.images = append(f.images, image)
	q := f.results[agent]
	if len(q) == 0 {
		return nil, errors.New("no fake result")
	}
	f.results[agent] = q[1:]
	return q[0].out, q[0].err
}

func keyFile(t *testing.T, p interface{ SecretsFile() string }, key, value string) {
	t.Helper()
	if err := secrets.Set(p.SecretsFile(), key, value); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyStepOK(t *testing.T) {
	p := testPaths(t)
	keyFile(t, p, "OPENCODE_API_KEY", verifySecret)
	v := &fakeVerifier{results: map[string][]fakeResult{"opencode": {{out: []byte("\x1b[0mOK\n")}}}}
	pr := &fakePrompter{confirms: []bool{true}}
	err := VerifyStep(context.Background(), Options{
		Paths: p, Prompter: pr, BaseImage: "localhost/agent-sandbox-base:abc", Verifier: v,
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(v.calls) != 1 || v.calls[0] != "opencode" || v.images[0] != "localhost/agent-sandbox-base:abc" {
		t.Errorf("calls = %q images = %q", v.calls, v.images)
	}
	out := pr.out.String()
	if !strings.Contains(out, "OpenCode") || !strings.Contains(out, "✓") {
		t.Errorf("output = %s", out)
	}
	if strings.Contains(out, verifySecret) {
		t.Error("output contains the key")
	}
}

func TestVerifyStepAuthPasteAgain(t *testing.T) {
	p := testPaths(t)
	keyFile(t, p, "OPENCODE_API_KEY", verifySecret)
	const newKey = "oc-new-key-012345678901234567890123456789012345"
	v := &fakeVerifier{results: map[string][]fakeResult{"opencode": {
		{out: []byte("401 unauthorized key=" + verifySecret), err: errors.New("exit 1")},
		{out: []byte("OK")},
	}}}
	pr := &fakePrompter{confirms: []bool{true}, choices: []int{0}, secrets: []string{newKey}}
	err := VerifyStep(context.Background(), Options{
		Paths: p, Prompter: pr, BaseImage: "img", Verifier: v, Permissive: true,
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(v.calls) != 2 {
		t.Errorf("calls = %q", v.calls)
	}
	b, err := os.ReadFile(p.SecretsFile())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), newKey) || strings.Contains(string(b), verifySecret) {
		t.Errorf("key not replaced: %s", b)
	}
	out := pr.out.String()
	for _, s := range []string{verifySecret, newKey} {
		if strings.Contains(out, s) {
			t.Error("output contains a key")
		}
	}
	if !strings.Contains(strings.Join(pr.prompts, "\n"), "imported") {
		t.Errorf("imported key not mentioned: %q", pr.prompts)
	}
	if !strings.Contains(out, "rejected this key") {
		t.Errorf("no rejection message: %s", out)
	}
	if !strings.Contains(out, "key from your OpenCode login was rejected") {
		t.Errorf("imported key not named in the rejection: %s", out)
	}
}

func TestVerifyStepAuthKeepAndRemove(t *testing.T) {
	for name, choice := range map[string]int{"keep": 1, "remove": 2} {
		t.Run(name, func(t *testing.T) {
			p := testPaths(t)
			keyFile(t, p, "CLAUDE_CODE_OAUTH_TOKEN", "sk-ant-oat01-old")
			v := &fakeVerifier{results: map[string][]fakeResult{"claude": {
				{out: []byte("401 invalid api key"), err: errors.New("exit 1")},
			}}}
			pr := &fakePrompter{confirms: []bool{true}, choices: []int{choice}}
			err := VerifyStep(context.Background(), Options{
				Paths: p, Prompter: pr, BaseImage: "img", Verifier: v,
			}, false)
			if err != nil {
				t.Fatal(err)
			}
			keys, _ := secrets.Keys(p.SecretsFile())
			if choice == 1 && (len(keys) != 1 || keys[0] != "CLAUDE_CODE_OAUTH_TOKEN") {
				t.Errorf("keep keys = %q", keys)
			}
			if choice == 2 && len(keys) != 0 {
				t.Errorf("remove keys = %q", keys)
			}
			if strings.Contains(pr.out.String(), "sk-ant-oat01-old") {
				t.Error("output contains the token")
			}
		})
	}
}

func TestVerifyStepNoGoAccess(t *testing.T) {
	p := testPaths(t)
	keyFile(t, p, "OPENCODE_API_KEY", verifySecret)
	v := &fakeVerifier{results: map[string][]fakeResult{"opencode": {
		{out: []byte("403 forbidden: this key has no OpenCode Go access"), err: errors.New("exit 1")},
	}}}
	pr := &fakePrompter{confirms: []bool{true}}
	err := VerifyStep(context.Background(), Options{
		Paths: p, Prompter: pr, BaseImage: "img", Verifier: v,
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	out := pr.out.String()
	if !strings.Contains(out, "no OpenCode Go access") {
		t.Errorf("output = %s", out)
	}
	if len(pr.choices) != 0 {
		t.Errorf("asked to replace a valid-but-not-entitled key: %v", pr.choices)
	}
	keys, _ := secrets.Keys(p.SecretsFile())
	if len(keys) != 1 {
		t.Errorf("key was not kept: %q", keys)
	}
}

func TestVerifyStepNetworkErrorKeepsKeyAndPointsAtDoctor(t *testing.T) {
	p := testPaths(t)
	keyFile(t, p, "OPENCODE_API_KEY", verifySecret)
	v := &fakeVerifier{results: map[string][]fakeResult{"opencode": {
		{out: []byte("dial tcp: i/o timeout"), err: errors.New("exit 1")},
	}}}
	pr := &fakePrompter{confirms: []bool{true}}
	err := VerifyStep(context.Background(), Options{
		Paths: p, Prompter: pr, BaseImage: "img", Verifier: v,
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	out := pr.out.String()
	if !strings.Contains(out, "doctor") {
		t.Errorf("no doctor hint: %s", out)
	}
	keys, _ := secrets.Keys(p.SecretsFile())
	if len(keys) != 1 {
		t.Errorf("key was not kept: %q", keys)
	}
}

func TestVerifyStepSkipsWithoutBaseImage(t *testing.T) {
	p := testPaths(t)
	keyFile(t, p, "OPENCODE_API_KEY", verifySecret)
	v := &fakeVerifier{}
	pr := &fakePrompter{}
	err := VerifyStep(context.Background(), Options{
		Paths: p, Prompter: pr, BaseImage: "", Verifier: v,
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(v.calls) != 0 {
		t.Errorf("verified without an image: %q", v.calls)
	}
	if len(pr.confirms) != 0 || len(pr.choices) != 0 {
		t.Errorf("asked without an image: %v %v", pr.confirms, pr.choices)
	}
	if !strings.Contains(pr.out.String(), "agent-sandbox build") {
		t.Errorf("no build hint: %s", pr.out.String())
	}
}

func TestVerifyStepSkipsWithoutKeys(t *testing.T) {
	p := testPaths(t)
	v := &fakeVerifier{}
	pr := &fakePrompter{}
	if err := VerifyStep(context.Background(), Options{
		Paths: p, Prompter: pr, BaseImage: "img", Verifier: v,
	}, false); err != nil {
		t.Fatal(err)
	}
	if len(v.calls) != 0 || len(pr.confirms) != 0 {
		t.Error("asked or verified without keys")
	}
}

func TestVerifyStepMentionsImportAndCanDecline(t *testing.T) {
	p := testPaths(t)
	keyFile(t, p, "OPENCODE_API_KEY", verifySecret)
	v := &fakeVerifier{}
	pr := &fakePrompter{confirms: []bool{false}}
	if err := VerifyStep(context.Background(), Options{
		Paths: p, Prompter: pr, BaseImage: "img", Verifier: v,
	}, true); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(pr.prompts, "\n"), "imported") {
		t.Errorf("prompt = %q", pr.prompts)
	}
	if len(v.calls) != 0 {
		t.Error("verified after decline")
	}
}

func TestRunUsesTheTagItJustBuilt(t *testing.T) {
	p := testPaths(t)
	keyFile(t, p, "OPENCODE_API_KEY", verifySecret)
	v := &fakeVerifier{results: map[string][]fakeResult{"opencode": {{out: []byte("OK")}}}}
	pr := &fakePrompter{
		confirms: []bool{false, false, false, true, true},
		choices:  []int{1, 0, 2}, // file store; keep OpenCode; default agent none
	}
	built := 0
	err := Run(context.Background(), Options{
		Paths: p, Prompter: pr, BaseImage: "", Verifier: v,
		BuildBase: func(context.Context) (string, error) { built++; return "localhost/agent-sandbox-base:new", nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if built != 1 {
		t.Fatalf("build calls = %d", built)
	}
	if len(v.images) != 1 || v.images[0] != "localhost/agent-sandbox-base:new" {
		t.Errorf("verification images = %q", v.images)
	}
}

func TestVerifyStepKeyUnavailable(t *testing.T) {
	p := testPaths(t)
	keyFile(t, p, "CLAUDE_CODE_OAUTH_TOKEN", "sk-ant-oat01-old")
	v := &fakeVerifier{results: map[string][]fakeResult{"claude": {
		{err: &KeyUnavailableError{Name: "CLAUDE_CODE_OAUTH_TOKEN", Store: "/store", Err: errors.New("missing")}},
	}}}
	pr := &fakePrompter{confirms: []bool{true}}
	if err := VerifyStep(context.Background(), Options{
		Paths: p, Prompter: pr, BaseImage: "img", Verifier: v,
	}, false); err != nil {
		t.Fatal(err)
	}
	out := pr.out.String()
	if !strings.Contains(out, "Couldn't read CLAUDE_CODE_OAUTH_TOKEN") || !strings.Contains(out, "agent-sandbox setup") {
		t.Errorf("output = %s", out)
	}
	if len(pr.choices) != 0 {
		t.Error("asked to replace an unreadable key")
	}
}

func TestVerifyStepBothAgents(t *testing.T) {
	p := testPaths(t)
	keyFile(t, p, "CLAUDE_CODE_OAUTH_TOKEN", "sk-ant-oat01-ok")
	keyFile(t, p, "OPENCODE_API_KEY", verifySecret)
	v := &fakeVerifier{results: map[string][]fakeResult{
		"claude":   {{out: []byte("OK")}},
		"opencode": {{out: []byte("OK")}},
	}}
	pr := &fakePrompter{confirms: []bool{true}}
	if err := VerifyStep(context.Background(), Options{
		Paths: p, Prompter: pr, BaseImage: "img", Verifier: v,
	}, false); err != nil {
		t.Fatal(err)
	}
	if strings.Join(v.calls, ",") != "claude,opencode" {
		t.Errorf("calls = %q", v.calls)
	}
}

type fakeCombined struct {
	calls     [][]string
	envs      [][]string
	deadlines []bool
	results   []fakeResult
	onExec    func()
}

func (f *fakeCombined) CombinedOutput(ctx context.Context, env []string, name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, append([]string{name}, args...))
	f.envs = append(f.envs, append([]string{}, env...))
	_, ok := ctx.Deadline()
	f.deadlines = append(f.deadlines, ok)
	if f.onExec != nil && len(args) > 0 && args[0] == "exec" {
		f.onExec()
	}
	q := f.results
	if len(q) == 0 {
		return nil, nil
	}
	f.results = q[1:]
	return q[0].out, q[0].err
}

func TestContainerVerifierArgs(t *testing.T) {
	sf := filepath.Join(t.TempDir(), "secrets.env")
	if err := secrets.Set(sf, "CLAUDE_CODE_OAUTH_TOKEN", "sk-ant-oat01-verify-arg"); err != nil {
		t.Fatal(err)
	}
	c := &fakeCombined{results: []fakeResult{{}, {out: []byte("OK")}, {}}}
	v := NewContainerVerifier(secrets.FileStore{Path: sf}, c)
	out, err := v.Verify(context.Background(), "claude", "localhost/agent-sandbox-base:abc")
	if err != nil || string(out) != "OK" {
		t.Fatalf("out = %q err = %v", out, err)
	}
	if len(c.calls) != 3 {
		t.Fatalf("calls = %q", c.calls)
	}
	run, exec, cleanup := c.calls[0], c.calls[1], c.calls[2]
	if run[0] != "container" || run[1] != "run" || !containsString(run, "-d") {
		t.Errorf("run argv = %q", run)
	}
	for _, a := range run {
		if a == "--env-file" || strings.Contains(a, "CLAUDE_CODE_OAUTH_TOKEN") {
			t.Errorf("run argv has a secret flag: %q", run)
		}
	}
	if len(c.envs[0]) != 0 {
		t.Errorf("run env = %q", c.envs[0])
	}
	if exec[0] != "container" || exec[1] != "exec" || !containsString(exec, "--env") || !containsString(exec, "CLAUDE_CODE_OAUTH_TOKEN") {
		t.Errorf("exec argv = %q", exec)
	}
	if strings.Contains(strings.Join(exec, "\x00"), "sk-ant-oat01-verify-arg") {
		t.Error("value in exec argv")
	}
	if len(c.envs[1]) != 1 || c.envs[1][0] != "CLAUDE_CODE_OAUTH_TOKEN=sk-ant-oat01-verify-arg" {
		t.Errorf("exec env = %q", c.envs[1])
	}
	if cleanup[0] != "container" || cleanup[1] != "delete" || cleanup[2] != "--force" {
		t.Errorf("cleanup = %q", cleanup)
	}
	name := run[4]
	if cleanup[3] != name {
		t.Errorf("cleanup removes %q, run used %q", cleanup[3], name)
	}
	for _, ok := range c.deadlines {
		if !ok {
			t.Error("a verifier command has no deadline")
		}
	}
}

func TestContainerVerifierLeastPrivilege(t *testing.T) {
	sf := filepath.Join(t.TempDir(), "secrets.env")
	if err := secrets.Set(sf, "CLAUDE_CODE_OAUTH_TOKEN", "sk-ant-oat01-verify-least"); err != nil {
		t.Fatal(err)
	}
	if err := secrets.Set(sf, "OPENCODE_API_KEY", verifySecret); err != nil {
		t.Fatal(err)
	}
	c := &fakeCombined{results: []fakeResult{{}, {out: []byte("OK")}, {}, {}, {out: []byte("OK")}, {}}}
	v := NewContainerVerifier(secrets.FileStore{Path: sf}, c)
	if _, err := v.Verify(context.Background(), "claude", "img"); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(context.Background(), "opencode", "img"); err != nil {
		t.Fatal(err)
	}
	if len(c.envs) != 6 {
		t.Fatalf("envs = %q", c.envs)
	}
	if len(c.envs[1]) != 1 || c.envs[1][0] != "CLAUDE_CODE_OAUTH_TOKEN=sk-ant-oat01-verify-least" {
		t.Errorf("claude env = %q", c.envs[1])
	}
	if len(c.envs[4]) != 1 || c.envs[4][0] != "OPENCODE_API_KEY="+verifySecret {
		t.Errorf("opencode env = %q", c.envs[4])
	}
	for _, run := range []int{0, 3} {
		if len(c.envs[run]) != 0 {
			t.Errorf("run %d env = %q", run, c.envs[run])
		}
		for _, a := range c.calls[run] {
			if strings.Contains(a, "CLAUDE_CODE_OAUTH_TOKEN") || strings.Contains(a, "OPENCODE_API_KEY") {
				t.Errorf("run argv has a key name: %q", c.calls[run])
			}
		}
	}
}

func TestContainerVerifierMissingKey(t *testing.T) {
	sf := filepath.Join(t.TempDir(), "secrets.env")
	if err := secrets.Set(sf, "OPENCODE_API_KEY", verifySecret); err != nil {
		t.Fatal(err)
	}
	c := &fakeCombined{}
	_, err := NewContainerVerifier(secrets.FileStore{Path: sf}, c).Verify(context.Background(), "claude", "img")
	var ke *KeyUnavailableError
	if !errors.As(err, &ke) || ke.Name != "CLAUDE_CODE_OAUTH_TOKEN" {
		t.Fatalf("err = %v", err)
	}
	if len(c.calls) != 0 {
		t.Errorf("ran without the key: %q", c.calls)
	}
}

// An empty value is read fine but is no key: the error says so, never
// "<nil>".
func TestContainerVerifierEmptyKey(t *testing.T) {
	sf := filepath.Join(t.TempDir(), "secrets.env")
	if err := secrets.Set(sf, "CLAUDE_CODE_OAUTH_TOKEN", ""); err != nil {
		t.Fatal(err)
	}
	c := &fakeCombined{}
	_, err := NewContainerVerifier(secrets.FileStore{Path: sf}, c).Verify(context.Background(), "claude", "img")
	var ke *KeyUnavailableError
	if !errors.As(err, &ke) || ke.Err == nil || strings.Contains(err.Error(), "<nil>") || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("err = %v", err)
	}
	if len(c.calls) != 0 {
		t.Errorf("ran without the key: %q", c.calls)
	}
}

func TestContainerVerifierCleanupOnError(t *testing.T) {
	sf := filepath.Join(t.TempDir(), "secrets.env")
	if err := secrets.Set(sf, "OPENCODE_API_KEY", verifySecret); err != nil {
		t.Fatal(err)
	}
	c := &fakeCombined{results: []fakeResult{{}, {out: []byte("timeout"), err: context.DeadlineExceeded}, {}}}
	v := NewContainerVerifier(secrets.FileStore{Path: sf}, c)
	if _, err := v.Verify(context.Background(), "opencode", "img"); err == nil {
		t.Fatal("timeout reported success")
	}
	if len(c.calls) != 3 {
		t.Fatalf("calls = %q", c.calls)
	}
	cleanup := c.calls[2]
	if len(cleanup) != 4 || cleanup[0] != "container" || cleanup[1] != "delete" || cleanup[2] != "--force" {
		t.Errorf("cleanup argv = %q", cleanup)
	}
	if cleanup[3] != c.calls[0][4] {
		t.Errorf("cleanup removes %q, run used %q", cleanup[3], c.calls[0][4])
	}
	if !c.deadlines[2] {
		t.Error("cleanup has no deadline")
	}
}

func TestContainerVerifierCleanupOnCancel(t *testing.T) {
	sf := filepath.Join(t.TempDir(), "secrets.env")
	if err := secrets.Set(sf, "OPENCODE_API_KEY", verifySecret); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	c := &fakeCombined{
		results: []fakeResult{{}, {err: context.Canceled}, {}},
		onExec:  cancel,
	}
	if _, err := NewContainerVerifier(secrets.FileStore{Path: sf}, c).Verify(ctx, "opencode", "img"); err == nil {
		t.Fatal("cancel reported success")
	}
	if len(c.calls) != 3 || c.calls[2][1] != "delete" {
		t.Errorf("cleanup did not run: %q", c.calls)
	}
}

func TestContainerVerifierUnknownAgent(t *testing.T) {
	c := &fakeCombined{}
	if _, err := NewContainerVerifier(secrets.FileStore{Path: "sf"}, c).Verify(context.Background(), "nope", "img"); err == nil {
		t.Fatal("accepted an unknown agent")
	}
	if len(c.calls) != 0 {
		t.Errorf("ran a command: %q", c.calls)
	}
}

func TestClassifyVerifyOutput(t *testing.T) {
	tests := []struct {
		name  string
		agent string
		out   string
		err   error
		want  VerifyOutcome
	}{
		{name: "ok", agent: "claude", out: "OK", want: VerifyOK},
		{name: "claude 401", agent: "claude", out: "API Error: 401 invalid api key", err: errors.New("x"), want: VerifyAuth},
		{name: "claude login", agent: "claude", out: "Invalid API key · Please run /login", err: errors.New("x"), want: VerifyAuth},
		{name: "opencode 401", agent: "opencode", out: "AI_APICallError: 401 Unauthorized", err: errors.New("x"), want: VerifyAuth},
		{name: "opencode reconnect", agent: "opencode", out: "Error: Reconnect OpenCode Console to continue.", err: errors.New("x"), want: VerifyAuth},
		{name: "opencode no go", agent: "opencode", out: "403 forbidden: no OpenCode Go access", err: errors.New("x"), want: VerifyNoGo},
		{name: "opencode not subscribed", agent: "opencode", out: "you are not subscribed to OpenCode Go", err: errors.New("x"), want: VerifyNoGo},
		{name: "network", agent: "claude", out: "dial tcp 1.2.3.4:443: i/o timeout", err: errors.New("x"), want: VerifyNetwork},
		{name: "dns", agent: "opencode", out: "no such host api.opencode.ai", err: errors.New("x"), want: VerifyNetwork},
		{name: "other", agent: "claude", out: "unexpected exit", err: errors.New("x"), want: VerifyError},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, _ := classifyVerifyOutput(tt.agent, []byte(tt.out), tt.err)
			if got != tt.want {
				t.Errorf("got %q want %q", got, tt.want)
			}
		})
	}
}

func containsString(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

func TestVerifyStepGenericErrorBothAgents(t *testing.T) {
	for _, agent := range []string{"claude", "opencode"} {
		t.Run(agent, func(t *testing.T) {
			p := testPaths(t)
			key, value := "CLAUDE_CODE_OAUTH_TOKEN", "sk-ant-oat01-old"
			if agent == "opencode" {
				key, value = "OPENCODE_API_KEY", verifySecret
			}
			keyFile(t, p, key, value)
			v := &fakeVerifier{results: map[string][]fakeResult{agent: {
				{out: []byte("unexpected exit"), err: errors.New("exit 1")},
			}}}
			pr := &fakePrompter{confirms: []bool{true}}
			if err := VerifyStep(context.Background(), Options{
				Paths: p, Prompter: pr, BaseImage: "img", Verifier: v,
			}, false); err != nil {
				t.Fatal(err)
			}
			out := pr.out.String()
			if !strings.Contains(out, "Couldn't verify") || !strings.Contains(out, "doctor") {
				t.Errorf("output = %s", out)
			}
			keys, _ := secrets.Keys(p.SecretsFile())
			if len(keys) != 1 {
				t.Errorf("key was not kept: %q", keys)
			}
		})
	}
}
