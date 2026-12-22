//go:build darwin

package config

// hostOS is the host platform whose guest paths and mount rules apply.
func hostOS() string { return "darwin" }
