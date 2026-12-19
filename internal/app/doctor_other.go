//go:build !darwin

package app

import (
	"context"
	"fmt"
	"io"

	"k8c.io/agent-sandbox/internal/doctor"
)

// Doctor is macOS only (spec 13).
func Doctor(_ context.Context, out io.Writer) (int, error) {
	fmt.Fprintln(out, doctor.ErrUnsupported)
	return 2, nil
}
