package setup

import (
	"context"
	"sort"

	"k8c.io/agent-sandbox/internal/engine"
	"k8c.io/agent-sandbox/internal/labels"
	"k8c.io/agent-sandbox/internal/shellquote"
	"k8c.io/agent-sandbox/internal/volstore"
)

// VolumeLister lists the runtime's volumes. engine.Engine implements it.
type VolumeLister interface {
	ListVolumes(ctx context.Context, labels map[string]string) ([]engine.Volume, error)
}

// ExistingProjectVolumes returns the project roots that already have a home
// volume, sorted: runtime named volumes (podman) plus host-directory-backed
// ones (Apple container, spec 3.5). Only labels and metadata are read.
func ExistingProjectVolumes(ctx context.Context, l VolumeLister, dataDir string) ([]string, error) {
	seen := map[string]bool{}
	var roots []string
	add := func(root string) {
		if root == "" || seen[root] {
			return
		}
		seen[root] = true
		roots = append(roots, root)
	}
	if l != nil {
		vols, err := l.ListVolumes(ctx, labels.Owned())
		if err != nil {
			return nil, err
		}
		for _, v := range vols {
			add(v.Labels[labels.Project])
		}
	}
	if dataDir != "" {
		entries, err := volstore.List(volstore.Root(dataDir))
		if err != nil {
			return nil, err
		}
		for _, v := range entries {
			if v.Home {
				add(v.Project)
			}
		}
	}
	sort.Strings(roots)
	return roots, nil
}

// VolumesStep is setup step 9 (spec 13.2): warn that the new home seed reaches only new
// volumes, and print the prune command. It never prunes anything itself.
func VolumesStep(ctx context.Context, o Options) error {
	roots, err := ExistingProjectVolumes(ctx, o.Volumes, o.Paths.DataDir)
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
		// Pasted into a shell: one quoted word, whatever the root holds.
		o.Prompter.Printf("  cd %s && agent-sandbox prune volumes", shellquote.Quote(root))
	}
	return nil
}
