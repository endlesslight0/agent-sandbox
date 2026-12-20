package setup

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"k8c.io/agent-sandbox/internal/engine"
	"k8c.io/agent-sandbox/internal/labels"
)

type fakeVolumes struct {
	vols   []engine.Volume
	err    error
	filter map[string]string
}

func (f *fakeVolumes) ListVolumes(_ context.Context, filter map[string]string) ([]engine.Volume, error) {
	f.filter = filter
	return f.vols, f.err
}

func TestExistingProjectVolumes(t *testing.T) {
	v := &fakeVolumes{vols: []engine.Volume{
		{Name: "asb-b-home", Labels: map[string]string{labels.Project: "/b"}},
		{Name: "asb-a-home", Labels: map[string]string{labels.Project: "/a"}},
		{Name: "asb-a-cache", Labels: map[string]string{labels.Project: "/a"}},
		{Name: "asb-x-home", Labels: map[string]string{}},
	}}
	roots, err := ExistingProjectVolumes(context.Background(), v, "")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(roots, ",") != "/a,/b" {
		t.Errorf("roots = %q", roots)
	}
	if v.filter[labels.Managed] != labels.ManagedValue {
		t.Errorf("filter = %v", v.filter)
	}
}

func TestVolumesStepWarnsOnlyForExistingHomes(t *testing.T) {
	p := testPaths(t)
	// Production paths are canonical; the volume store refuses a symlinked ancestor.
	if real, err := filepath.EvalSymlinks(filepath.Dir(p.DataDir)); err == nil {
		p.DataDir = filepath.Join(real, filepath.Base(p.DataDir))
	}
	pr := &fakePrompter{}
	v := &fakeVolumes{vols: []engine.Volume{
		{Name: "asb-a-home", Labels: map[string]string{labels.Project: "/Users/me/work/a"}},
	}}
	if err := VolumesStep(context.Background(), Options{Paths: p, Prompter: pr, Volumes: v}); err != nil {
		t.Fatal(err)
	}
	out := pr.out.String()
	for _, want := range []string{"/Users/me/work/a", "only to new home volumes", "agent-sandbox prune volumes"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q: %s", want, out)
		}
	}
}

// The printed command is pasted into a shell (spec 13.2): the project root
// is one shell-quoted word, so a space or `;` in it cannot split or inject.
func TestVolumesStepQuotesTheProjectRoot(t *testing.T) {
	pr := &fakePrompter{}
	v := &fakeVolumes{vols: []engine.Volume{
		{Name: "asb-a-home", Labels: map[string]string{labels.Project: "/Users/me/My Project; touch x"}},
	}}
	if err := VolumesStep(context.Background(), Options{Prompter: pr, Volumes: v}); err != nil {
		t.Fatal(err)
	}
	if want := "cd '/Users/me/My Project; touch x' && agent-sandbox prune volumes"; !strings.Contains(pr.out.String(), want) {
		t.Errorf("output lacks %q:\n%s", want, pr.out.String())
	}
}

func TestVolumesStepQuietWithoutVolumes(t *testing.T) {
	pr := &fakePrompter{}
	if err := VolumesStep(context.Background(), Options{Prompter: pr, Volumes: &fakeVolumes{}}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(pr.out.String(), "prune volumes") {
		t.Errorf("warned without volumes: %s", pr.out.String())
	}
}

func TestVolumesStepListErrorIsAWarning(t *testing.T) {
	pr := &fakePrompter{}
	err := VolumesStep(context.Background(), Options{Prompter: pr, Volumes: &fakeVolumes{err: errors.New("no runtime")}})
	if err != nil {
		t.Fatalf("list error stopped setup: %v", err)
	}
	if !strings.Contains(pr.out.String(), "no runtime") {
		t.Errorf("error not reported: %s", pr.out.String())
	}
}
