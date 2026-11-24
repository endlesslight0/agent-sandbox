//go:build !darwin

package app

import (
	"context"
	"fmt"
	"io"

	"k8c.io/agent-sandbox/internal/doctor"
)

// Doctor is macOS only (D1).
func Doctor(_ context.Context, out io.Writer) (int, error) {
	fmt.Fprintln(out, doctor.ErrUnsupported)
	return 2, nil
}
