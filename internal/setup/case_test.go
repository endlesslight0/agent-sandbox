package setup

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
)

type fakeCaseProbes struct {
	home         bool
	homeErr      error
	volumes      []string
	volumesErr   error
	container    string
	containerErr error
	exists       map[string]bool
	existsAfter  map[string]bool
	added        [][2]string
	addErr       error
	cs           map[string]bool
	csErr        error
}

func (f *fakeCaseProbes) HomeCaseSensitive() (bool, error) { return f.home, f.homeErr }
func (f *fakeCaseProbes) CaseSensitiveVolumes() ([]string, error) {
	return f.volumes, f.volumesErr
}
func (f *fakeCaseProbes) BootAPFSContainer(context.Context) (string, error) {
	return f.container, f.containerErr
}
func (f *fakeCaseProbes) VolumeExists(name string) (bool, error) {
	if len(f.added) > 0 && f.existsAfter != nil {
		return f.existsAfter[name], nil
	}
	return f.exists[name], nil
}
func (f *fakeCaseProbes) AddVolume(_ context.Context, container, name string) error {
	f.added = append(f.added, [2]string{container, name})
	return f.addErr
}
func (f *fakeCaseProbes) VolumeCaseSensitive(name string) (bool, error) {
	return f.cs[name], f.csErr
}

func TestCaseSensitivityHomeAlreadyCaseSensitive(t *testing.T) {
	pr := &fakePrompter{}
	if err := CaseSensitivityStep(context.Background(), Options{
		Paths: testPaths(t), Prompter: pr, CaseProbes: &fakeCaseProbes{home: true},
	}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(pr.out.String(), "✓") || len(pr.prompts) != 0 {
		t.Errorf("out = %q prompts = %q", pr.out.String(), pr.prompts)
	}
}

func TestCaseSensitivityOptInAlreadySet(t *testing.T) {
	pr := &fakePrompter{}
	if err := CaseSensitivityStep(context.Background(), Options{
		Paths: testPaths(t), Prompter: pr, AllowCaseInsensitive: true,
	}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(pr.out.String(), "allow_case_insensitive_fs is set") || len(pr.prompts) != 0 {
		t.Errorf("out = %q prompts = %q", pr.out.String(), pr.prompts)
	}
}

func TestCaseSensitivityNoCSVolume(t *testing.T) {
	pr := &fakePrompter{choices: []int{2}}
	s := &Summary{}
	if err := CaseSensitivityStep(context.Background(), Options{
		Paths: testPaths(t), Prompter: pr, Summary: s,
		CaseProbes: &fakeCaseProbes{},
	}); err != nil {
		t.Fatal(err)
	}
	out := pr.out.String()
	t.Log(out)
	if len(pr.chooseOptions) > 0 {
		t.Logf("choice options: %q", pr.chooseOptions[0])
	}
	for _, want := range []string{"ENVRC", "reported after", "shares free space", "refused", "doctor"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if len(pr.chooseOptions) != 1 || len(pr.chooseOptions[0]) != 3 ||
		!strings.Contains(pr.chooseOptions[0][0], "Create") ||
		!strings.Contains(pr.chooseOptions[0][1], "Allow") ||
		!strings.Contains(pr.chooseOptions[0][2], "Skip") {
		t.Errorf("options = %q", pr.chooseOptions)
	}
	// The summary lists only what was written (spec 13.5).
	if strings.Contains(s.Render(), "Case sensitivity") {
		t.Errorf("summary lists a skip: %s", s.Render())
	}
}

func TestCaseSensitivityExistingVolume(t *testing.T) {
	pr := &fakePrompter{choices: []int{0}}
	s := &Summary{}
	if err := CaseSensitivityStep(context.Background(), Options{
		Paths: testPaths(t), Prompter: pr, Summary: s,
		CaseProbes: &fakeCaseProbes{volumes: []string{"/Volumes/CS"}},
	}); err != nil {
		t.Fatal(err)
	}
	if len(pr.chooseOptions) != 1 || len(pr.chooseOptions[0]) != 3 || !strings.Contains(pr.chooseOptions[0][0], "existing") {
		t.Errorf("options = %q", pr.chooseOptions)
	}
	if !strings.Contains(pr.out.String(), "/Volumes/CS") {
		t.Errorf("output = %s", pr.out.String())
	}
	// projects_dir was written, so the summary names its undo (spec 13.5).
	if !strings.Contains(s.Render(), "using /Volumes/CS") || !strings.Contains(s.Render(), "remove projects_dir") {
		t.Errorf("summary = %s", s.Render())
	}
}

func TestCaseSensitivityCreateVolume(t *testing.T) {
	p := testPaths(t)
	pr := &fakePrompter{choices: []int{0}, confirms: []bool{true}, inputs: []string{"Code"}}
	cp := &fakeCaseProbes{container: "disk6", cs: map[string]bool{"Code": true}}
	s := &Summary{}
	if err := CaseSensitivityStep(context.Background(), Options{
		Paths: p, Prompter: pr, Summary: s, CaseProbes: cp,
	}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(pr.out.String(), `diskutil apfs addVolume disk6 "Case-sensitive APFS" Code`) {
		t.Errorf("output lacks the exact command:\n%s", pr.out.String())
	}
	if len(cp.added) != 1 || cp.added[0] != [2]string{"disk6", "Code"} {
		t.Errorf("added = %q", cp.added)
	}
	if !strings.Contains(s.Render(), "remove projects_dir from the global config; delete the volume with `diskutil apfs deleteVolume /Volumes/Code`") {
		t.Errorf("summary = %s", s.Render())
	}
	// Spec 13.2: a new volume is separate for Spotlight and Time Machine
	// (which includes it by default), and the user moves projects.
	for _, want := range []string{"Spotlight", "Time Machine", "includes it by default", "move"} {
		if !strings.Contains(pr.out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, pr.out.String())
		}
	}
}

func TestCaseSensitivityCreateDeclinedRunsNothing(t *testing.T) {
	pr := &fakePrompter{choices: []int{0, 2}, confirms: []bool{false}, inputs: []string{"Code"}}
	cp := &fakeCaseProbes{container: "disk6"}
	if err := CaseSensitivityStep(context.Background(), Options{
		Paths: testPaths(t), Prompter: pr, Summary: &Summary{}, CaseProbes: cp,
	}); err != nil {
		t.Fatal(err)
	}
	if len(cp.added) != 0 {
		t.Errorf("declined create ran: %q", cp.added)
	}
	if !strings.Contains(pr.out.String(), "Nothing changed") {
		t.Errorf("output = %s", pr.out.String())
	}
}

// The same flow through the real Terminal, which answers an empty line
// with the question's default: after the default was rejected the retry
// must not offer it again, or Enter repeats the rejected name forever and
// the empty-name refusal is unreachable.
func TestCaseSensitivityEmptyRetryWithTerminal(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	// Choice 1 (create), Enter (default Code, exists), Enter (empty: refused),
	// Other, decline the create, then Skip in the menu that returns.
	if _, err := w.WriteString("1\n\n\nOther\nn\n3\n"); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	var out strings.Builder
	cp := &fakeCaseProbes{container: "disk6", exists: map[string]bool{"Code": true}}
	if err := CaseSensitivityStep(context.Background(), Options{
		Paths: testPaths(t), Prompter: NewTerminal(r, &out), Summary: &Summary{}, CaseProbes: cp,
	}); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	for _, want := range []string{"Volume name [Code]: ", "already exists", "cannot be empty", "\"Case-sensitive APFS\" Other", "Nothing changed"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
	if strings.Count(out.String(), "[Code]") != 1 {
		t.Errorf("the rejected default was offered again:\n%s", out.String())
	}
}

// An empty name after a rejected one is refused with a reason and asked
// again (spec 13.2); only the first empty answer takes the default.
func TestCaseSensitivityNameCollisionThenEmptyAsksAgain(t *testing.T) {
	pr := &fakePrompter{choices: []int{0, 2}, confirms: []bool{false}, inputs: []string{"Code", "", "Other"}}
	cp := &fakeCaseProbes{container: "disk6", exists: map[string]bool{"Code": true}}
	s := &Summary{}
	if err := CaseSensitivityStep(context.Background(), Options{
		Paths: testPaths(t), Prompter: pr, Summary: s, CaseProbes: cp,
	}); err != nil {
		t.Fatal(err)
	}
	if len(cp.added) != 0 {
		t.Errorf("declined create ran: %q", cp.added)
	}
	out := pr.out.String()
	for _, want := range []string{"already exists", "cannot be empty", "diskutil apfs addVolume disk6 \"Case-sensitive APFS\" Other"} {
		if !strings.Contains(out, want) {
			t.Errorf("out lacks %q: %s", want, out)
		}
	}
	if len(pr.inputs) != 0 {
		t.Errorf("unanswered inputs: %q", pr.inputs)
	}
	if strings.Contains(s.Render(), "Case sensitivity") {
		t.Errorf("summary lists a declined create: %s", s.Render())
	}
}

func TestCaseSensitivityBadNamesRetry(t *testing.T) {
	pr := &fakePrompter{choices: []int{0}, confirms: []bool{true}, inputs: []string{".bad", "a:b", "a/b", "Good"}}
	cp := &fakeCaseProbes{container: "disk6", cs: map[string]bool{"Good": true}}
	s := &Summary{}
	if err := CaseSensitivityStep(context.Background(), Options{
		Paths: testPaths(t), Prompter: pr, Summary: s, CaseProbes: cp,
	}); err != nil {
		t.Fatal(err)
	}
	if len(cp.added) != 1 || cp.added[0][1] != "Good" {
		t.Errorf("added = %q", cp.added)
	}
	out := pr.out.String()
	for _, want := range []string{"cannot start", "cannot contain"} {
		if !strings.Contains(out, want) {
			t.Errorf("out lacks %q: %s", want, out)
		}
	}
	if !strings.Contains(s.Render(), "/Volumes/Good") {
		t.Errorf("summary = %s", s.Render())
	}
}

func TestCaseSensitivityAddFailureRecheckSucceeds(t *testing.T) {
	pr := &fakePrompter{choices: []int{0}, confirms: []bool{true, true}, inputs: []string{"Code"}}
	cp := &fakeCaseProbes{
		container: "disk6", addErr: errors.New("add failed"),
		existsAfter: map[string]bool{"Code": true}, cs: map[string]bool{"Code": true},
	}
	s := &Summary{}
	if err := CaseSensitivityStep(context.Background(), Options{
		Paths: testPaths(t), Prompter: pr, Summary: s, CaseProbes: cp,
	}); err != nil {
		t.Fatal(err)
	}
	out := pr.out.String()
	if !strings.Contains(out, `diskutil apfs addVolume disk6 "Case-sensitive APFS" Code`) ||
		!strings.Contains(out, "Run it yourself") {
		t.Errorf("output lacks manual hint:\n%s", out)
	}
	if len(cp.added) != 1 || cp.added[0][1] != "Code" {
		t.Errorf("added = %q", cp.added)
	}
	if !strings.Contains(s.Render(), "/Volumes/Code") {
		t.Errorf("summary = %s", s.Render())
	}
}

func TestCaseSensitivityRecheckDeclinedReturnsToMenu(t *testing.T) {
	pr := &fakePrompter{choices: []int{0, 2}, confirms: []bool{true, false}, inputs: []string{"Code"}}
	cp := &fakeCaseProbes{container: "disk6", addErr: errors.New("add failed")}
	s := &Summary{}
	if err := CaseSensitivityStep(context.Background(), Options{
		Paths: testPaths(t), Prompter: pr, Summary: s, CaseProbes: cp,
	}); err != nil {
		t.Fatal(err)
	}
	if len(pr.confirmQuestions) != 2 ||
		!strings.Contains(pr.confirmQuestions[0], "Create it now?") || pr.confirmDefaults[0] != false ||
		!strings.Contains(pr.confirmQuestions[1], "Re-check now?") || pr.confirmDefaults[1] != true {
		t.Errorf("confirms = %q defaults = %v", pr.confirmQuestions, pr.confirmDefaults)
	}
	if len(cp.added) != 1 || cp.added[0][1] != "Code" {
		t.Errorf("added = %q", cp.added)
	}
	if !strings.Contains(pr.out.String(), "creating the volume failed") ||
		!strings.Contains(pr.out.String(), "Run it yourself") {
		t.Errorf("output = %s", pr.out.String())
	}
	if len(pr.chooseOptions) != 2 || strings.Contains(s.Render(), "Case sensitivity") {
		t.Errorf("menus = %q summary = %s", pr.chooseOptions, s.Render())
	}
}

func TestCaseSensitivityAddFailureTranscript(t *testing.T) {
	pr := &fakePrompter{choices: []int{0, 2}, confirms: []bool{true, true}, inputs: []string{"Code"}}
	cp := &fakeCaseProbes{container: "disk6", addErr: errors.New("add failed")}
	s := &Summary{}
	if err := CaseSensitivityStep(context.Background(), Options{
		Paths: testPaths(t), Prompter: pr, Summary: s, CaseProbes: cp,
	}); err != nil {
		t.Fatal(err)
	}
	t.Log(pr.out.String())
	t.Logf("menu options: %q", pr.chooseOptions)
	if len(pr.chooseOptions) != 2 {
		t.Errorf("menus = %q", pr.chooseOptions)
	}
	// The summary lists only what was written (spec 13.5).
	if strings.Contains(s.Render(), "Case sensitivity") {
		t.Errorf("summary lists a skip: %s", s.Render())
	}
}

func TestCaseSensitivityCreatedNotCaseSensitiveReturnsToMenu(t *testing.T) {
	pr := &fakePrompter{choices: []int{0, 2}, confirms: []bool{true}, inputs: []string{"Code"}}
	cp := &fakeCaseProbes{container: "disk6", cs: map[string]bool{"Code": false}}
	s := &Summary{}
	if err := CaseSensitivityStep(context.Background(), Options{
		Paths: testPaths(t), Prompter: pr, Summary: s, CaseProbes: cp,
	}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(pr.out.String(), "not case-sensitive") {
		t.Errorf("output = %s", pr.out.String())
	}
	if strings.Contains(s.Render(), "Case sensitivity") {
		t.Errorf("summary lists a skip: %s", s.Render())
	}
}

func TestCaseSensitivityBootContainerMissingHidesCreate(t *testing.T) {
	pr := &fakePrompter{choices: []int{1}}
	cp := &fakeCaseProbes{containerErr: errors.New("no container")}
	if err := CaseSensitivityStep(context.Background(), Options{
		Paths: testPaths(t), Prompter: pr, Summary: &Summary{}, CaseProbes: cp,
	}); err != nil {
		t.Fatal(err)
	}
	if len(pr.chooseOptions) != 1 || len(pr.chooseOptions[0]) != 2 ||
		!strings.Contains(pr.chooseOptions[0][0], "Allow") || !strings.Contains(pr.chooseOptions[0][1], "Skip") {
		t.Errorf("options = %q", pr.chooseOptions)
	}
	if !strings.Contains(pr.out.String(), "couldn't find the boot APFS container") {
		t.Errorf("output = %s", pr.out.String())
	}
}

func TestCaseSensitivityQuotesNameAndUndo(t *testing.T) {
	name := "Asb Spike'CS"
	pr := &fakePrompter{choices: []int{0}, confirms: []bool{true}, inputs: []string{name}}
	cp := &fakeCaseProbes{container: "disk6", cs: map[string]bool{name: true}}
	s := &Summary{}
	if err := CaseSensitivityStep(context.Background(), Options{
		Paths: testPaths(t), Prompter: pr, Summary: s, CaseProbes: cp,
	}); err != nil {
		t.Fatal(err)
	}
	if len(cp.added) != 1 || cp.added[0][1] != name {
		t.Errorf("argv = %q", cp.added)
	}
	wantAdd := `diskutil apfs addVolume disk6 "Case-sensitive APFS" 'Asb Spike'\''CS'`
	wantUndo := "diskutil apfs deleteVolume '/Volumes/Asb Spike'\\''CS'"
	if !strings.Contains(pr.out.String(), wantAdd) {
		t.Errorf("add command missing from %s", pr.out.String())
	}
	if !strings.Contains(s.Render(), wantUndo) {
		t.Errorf("undo missing from %s", s.Render())
	}
}

func TestCaseSensitivityAllowOptIn(t *testing.T) {
	p := testPaths(t)
	pr := &fakePrompter{choices: []int{1}, confirms: []bool{true}}
	s := &Summary{}
	if err := CaseSensitivityStep(context.Background(), Options{
		Paths: p, Prompter: pr, Summary: s, CaseProbes: &fakeCaseProbes{},
	}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(p.GlobalConfig())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "allow_case_insensitive_fs = true") {
		t.Errorf("config = %s", b)
	}
	if !strings.Contains(s.Render(), "allow_case_insensitive_fs = true") {
		t.Errorf("summary = %s", s.Render())
	}
}

func TestCaseSensitivitySkip(t *testing.T) {
	pr := &fakePrompter{choices: []int{2}}
	s := &Summary{}
	if err := CaseSensitivityStep(context.Background(), Options{
		Paths: testPaths(t), Prompter: pr, Summary: s, CaseProbes: &fakeCaseProbes{},
	}); err != nil {
		t.Fatal(err)
	}
	out := pr.out.String()
	if !strings.Contains(out, "refused") || !strings.Contains(out, "doctor") {
		t.Errorf("output = %s", out)
	}
	// The summary lists only what was written (spec 13.5).
	if strings.Contains(s.Render(), "Case sensitivity") {
		t.Errorf("summary lists a skip: %s", s.Render())
	}
}

func TestCaseSensitivityProbeErrorStillOffersSkip(t *testing.T) {
	pr := &fakePrompter{choices: []int{2}}
	if err := CaseSensitivityStep(context.Background(), Options{
		Paths: testPaths(t), Prompter: pr, CaseProbes: &fakeCaseProbes{homeErr: errors.New("pathconf failed")},
	}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(pr.out.String(), "couldn't check") {
		t.Errorf("output = %s", pr.out.String())
	}
}

func globalConfigText(t *testing.T, o Options) string {
	t.Helper()
	b, err := os.ReadFile(o.Paths.GlobalConfig())
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The chosen volume is recorded, so a run on the case-insensitive disk can
// offer to clone the project there.
func TestCaseSensitivityCreateVolumeRecordsProjectsDir(t *testing.T) {
	o := Options{
		Paths: testPaths(t), Summary: &Summary{},
		Prompter:   &fakePrompter{choices: []int{0}, confirms: []bool{true}, inputs: []string{"Code"}},
		CaseProbes: &fakeCaseProbes{container: "disk6", cs: map[string]bool{"Code": true}},
	}
	if err := CaseSensitivityStep(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if got := globalConfigText(t, o); !strings.Contains(got, `projects_dir = "/Volumes/Code"`) {
		t.Errorf("config = %s", got)
	}
	if out := o.Prompter.(*fakePrompter).out.String(); !strings.Contains(out, "offers to clone") {
		t.Errorf("output does not explain the clone offer:\n%s", out)
	}
}

func TestCaseSensitivityExistingVolumeRecordsProjectsDir(t *testing.T) {
	o := Options{
		Paths: testPaths(t), Summary: &Summary{},
		Prompter:   &fakePrompter{choices: []int{0}},
		CaseProbes: &fakeCaseProbes{volumes: []string{"/Volumes/CS"}},
	}
	if err := CaseSensitivityStep(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if got := globalConfigText(t, o); !strings.Contains(got, `projects_dir = "/Volumes/CS"`) {
		t.Errorf("config = %s", got)
	}
}

func TestCaseSensitivityExistingVolumesChooseOne(t *testing.T) {
	pr := &fakePrompter{choices: []int{0, 1}}
	o := Options{
		Paths: testPaths(t), Summary: &Summary{}, Prompter: pr,
		CaseProbes: &fakeCaseProbes{volumes: []string{"/Volumes/A", "/Volumes/B"}},
	}
	if err := CaseSensitivityStep(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if len(pr.chooseOptions) != 2 || len(pr.chooseOptions[1]) != 2 || pr.chooseOptions[1][1] != "/Volumes/B" {
		t.Errorf("options = %q", pr.chooseOptions)
	}
	if got := globalConfigText(t, o); !strings.Contains(got, `projects_dir = "/Volumes/B"`) {
		t.Errorf("config = %s", got)
	}
}

// Declining "Create it now?" is not a completed choice: the menu returns
// (spec 13.2: it loops until a choice completes or skip), so a later Skip
// still prints the refusal warning and nothing is listed (spec 13.5).
func TestCaseSensitivityCreateDeclinedReturnsToMenu(t *testing.T) {
	pr := &fakePrompter{choices: []int{0, 2}, confirms: []bool{false}, inputs: []string{"Code"}}
	cp := &fakeCaseProbes{container: "disk6"}
	s := &Summary{}
	if err := CaseSensitivityStep(context.Background(), Options{
		Paths: testPaths(t), Prompter: pr, Summary: s, CaseProbes: cp,
	}); err != nil {
		t.Fatal(err)
	}
	if len(cp.added) != 0 {
		t.Errorf("declined create ran: %q", cp.added)
	}
	if len(pr.chooseOptions) != 2 || len(pr.choices) != 0 {
		t.Errorf("menus = %q, unanswered choices = %v", pr.chooseOptions, pr.choices)
	}
	out := pr.out.String()
	for _, want := range []string{"Nothing changed", "refused", "doctor"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(s.Render(), "Case sensitivity") {
		t.Errorf("summary lists a declined create: %s", s.Render())
	}
}

// A run refuses a project root containing ',' (everywhere) or '=' (macOS:
// Apple container's --mount syntax), so setup must not create a volume
// whose /Volumes path has one and record it as projects_dir.
func TestCaseSensitivityRefusesMountSyntaxNames(t *testing.T) {
	pr := &fakePrompter{choices: []int{0}, confirms: []bool{true}, inputs: []string{"My=Vol", "a,b", "Good"}}
	cp := &fakeCaseProbes{container: "disk6", cs: map[string]bool{"Good": true}}
	o := Options{Paths: testPaths(t), Prompter: pr, Summary: &Summary{}, CaseProbes: cp}
	if err := CaseSensitivityStep(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if len(cp.added) != 1 || cp.added[0][1] != "Good" {
		t.Errorf("added = %q", cp.added)
	}
	if n := strings.Count(pr.out.String(), "cannot contain '=' or ','"); n != 2 {
		t.Errorf("refusals = %d, want 2:\n%s", n, pr.out.String())
	}
	if got := globalConfigText(t, o); !strings.Contains(got, `projects_dir = "/Volumes/Good"`) {
		t.Errorf("config = %s", got)
	}
}

// An existing case-sensitive volume whose path a run would refuse is not
// offered: it is named with the reason, and the menu treats it as absent.
func TestCaseSensitivityIgnoresUnusableExistingVolume(t *testing.T) {
	pr := &fakePrompter{choices: []int{0}}
	o := Options{
		Paths: testPaths(t), Prompter: pr, Summary: &Summary{},
		CaseProbes: &fakeCaseProbes{volumes: []string{"/Volumes/My=Vol", "/Volumes/a,b", "/Volumes/CS"}},
	}
	if err := CaseSensitivityStep(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if len(pr.chooseOptions) != 1 || !strings.Contains(pr.chooseOptions[0][0], "existing") {
		t.Errorf("options = %q", pr.chooseOptions)
	}
	out := pr.out.String()
	for _, want := range []string{"/Volumes/My=Vol", "/Volumes/a,b"} {
		if !strings.Contains(out, want+" cannot hold projects") {
			t.Errorf("output does not name %s:\n%s", want, out)
		}
	}
	if got := globalConfigText(t, o); !strings.Contains(got, `projects_dir = "/Volumes/CS"`) {
		t.Errorf("config = %s", got)
	}
}

func TestCaseSensitivityOnlyUnusableVolumeOffersCreate(t *testing.T) {
	pr := &fakePrompter{choices: []int{2}}
	s := &Summary{}
	if err := CaseSensitivityStep(context.Background(), Options{
		Paths: testPaths(t), Prompter: pr, Summary: s,
		CaseProbes: &fakeCaseProbes{container: "disk6", volumes: []string{"/Volumes/My=Vol"}},
	}); err != nil {
		t.Fatal(err)
	}
	if len(pr.chooseOptions) != 1 || len(pr.chooseOptions[0]) != 3 || !strings.Contains(pr.chooseOptions[0][0], "Create") {
		t.Errorf("options = %q", pr.chooseOptions)
	}
	if strings.Contains(s.Render(), "Case sensitivity") {
		t.Errorf("summary = %s", s.Render())
	}
}
