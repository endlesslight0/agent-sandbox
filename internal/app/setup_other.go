//go:build !darwin

package app

import (
	"context"
	"fmt"
	"io"
)

// Setup is macOS only (spec 13).
func Setup(_ context.Context, out io.Writer) (int, error) {
	fmt.Fprintln(out, "agent-sandbox setup is not supported on Linux yet")
	return 2, nil
}
