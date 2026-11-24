package setup

import (
	"context"
	"sort"

	"k8c.io/agent-sandbox/internal/engine"
	"k8c.io/agent-sandbox/internal/labels"
)

// VolumeLister lists the runtime's volumes. engine.Engine implements it.
type VolumeLister interface {
	ListVolumes(ctx context.Context, labels map[string]string) ([]engine.Volume, error)
}

// ExistingProjectVolumes returns the project roots that already have a home
// volume, sorted. Only labels are read.
func ExistingProjectVolumes(ctx context.Context, l VolumeLister) ([]string, error) {
	if l == nil {
		return nil, nil
	}
	vols, err := l.ListVolumes(ctx, labels.Owned())
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var roots []string
	for _, v := range vols {
		root := v.Labels[labels.Project]
		if root == "" || seen[root] {
			continue
		}
		seen[root] = true
		roots = append(roots, root)
	}
	sort.Strings(roots)
	return roots, nil
}

// VolumesStep is setup step 7 (spec 13.2): warn that the new home seed reaches only new
// volumes, and print the prune command. It never prunes anything itself.
func VolumesStep(ctx context.Context, o Options) error {
	roots, err := ExistingProjectVolumes(ctx, o.Volumes)
	if err != nil {
		o.Prompter.Printf("  ! couldn't list existing sandbox volumes: %v", err)
		return nil
	}
	if len(roots) == 0 {
		return nil
	}
	o.Prompter.Printf("Existing sandbox homes:")
	for _, root := range roots {
		o.Prompter.Printf("  %s", root)
	}
	o.Prompter.Printf("The new settings in the home seed apply only to new home volumes.")
	o.Prompter.Printf("To apply them to an existing project, remove its volumes and start it again:")
	for _, root := range roots {
		o.Prompter.Printf("  cd %s && agent-sandbox prune volumes", root)
	}
	return nil
}
