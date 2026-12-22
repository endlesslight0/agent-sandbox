//go:build !darwin

package config

import "runtime"

// hostOS is the host platform whose guest paths and mount rules apply.
func hostOS() string { return runtime.GOOS }
