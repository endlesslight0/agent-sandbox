//go:build !darwin

package app

import (
	"context"
	"fmt"
	"io"

	"k8c.io/agent-sandbox/internal/doctor"
)

// Setup is macOS only (D1).
func Setup(_ context.Context, out io.Writer) (int, error) {
	fmt.Fprintln(out, doctor.ErrUnsupported)
	return 2, nil
}
