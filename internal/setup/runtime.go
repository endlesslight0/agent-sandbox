package setup

import (
	"context"
	"errors"
	"fmt"
)

// RuntimeStep is setup step 1: stop on a failed host check, and offer to
// start Apple container when only its service is down. The probes are filled
// by the caller, so this package does not depend on a Mac.
func RuntimeStep(ctx context.Context, o Options) error {
	if len(o.RuntimeFailures) > 0 {
		for _, c := range o.RuntimeFailures {
			fix := c.Fix
			if fix == "" {
				fix = "fix this and run `agent-sandbox setup` again"
			}
			o.Prompter.Printf("  ✗ %s: %s", c.Name, fix)
		}
		return fmt.Errorf("%d setup check(s) failed; fix them and run `agent-sandbox setup` again", len(o.RuntimeFailures))
	}
	if o.ServiceStopped {
		ok, err := o.Prompter.Confirm("Start Apple container now? (first start may download a ~200 MB kernel)", true)
		if err != nil {
			return err
		}
		if !ok {
			return errors.New("the Apple container service is not running; run `container system start`, then `agent-sandbox setup` again")
		}
		if o.StartService == nil {
			return errors.New("cannot start Apple container from setup; run `container system start`")
		}
		o.Prompter.Printf("  starting Apple container...")
		if err := o.StartService(ctx); err != nil {
			return fmt.Errorf("starting Apple container: %w", err)
		}
		o.Prompter.Printf("  ✓ Apple container is running")
		if o.RecheckRuntime != nil {
			failures, stopped, err := o.RecheckRuntime(ctx)
			if err != nil {
				return err
			}
			if stopped {
				return errors.New("the Apple container service is still not running")
			}
			if len(failures) > 0 {
				for _, c := range failures {
					fix := c.Fix
					if fix == "" {
						fix = "fix this and run `agent-sandbox setup` again"
					}
					o.Prompter.Printf("  ✗ %s: %s", c.Name, fix)
				}
				return fmt.Errorf("%d setup check(s) failed after starting Apple container", len(failures))
			}
		}
	}
	return nil
}
