package setup

import (
	"context"
	"fmt"
)

// BuildStep is setup step 8 (spec 13.2): offer to build the base image. An
// existing image is reported and left alone. It returns the image tag to use
// for verification, or "" when the image is not built.
func BuildStep(ctx context.Context, o Options) (string, error) {
	if o.BaseImage != "" {
		o.Prompter.Printf("Base image: built (%s)", o.BaseImage)
		return o.BaseImage, nil
	}
	if o.BuildBase == nil {
		o.Prompter.Printf("Base image: not built. Run `agent-sandbox build`.")
		return "", nil
	}
	ok, err := o.Prompter.Confirm("Build the base image now (about 3 minutes)?", true)
	if err != nil {
		return "", err
	}
	if !ok {
		o.Prompter.Printf("Skipped the base image build; key verification will be skipped too.")
		o.Prompter.Printf("Run `agent-sandbox build`, then `agent-sandbox setup` again.")
		return "", nil
	}
	o.Prompter.Printf("Building the base image...")
	tag, err := o.BuildBase(ctx)
	if err != nil {
		return "", fmt.Errorf("building the base image: %w", err)
	}
	o.Prompter.Printf("  ✓ base image built (%s)", tag)
	o.Summary.Add("Base image: "+tag, "remove it with `agent-sandbox prune images --base`")
	return tag, nil
}
