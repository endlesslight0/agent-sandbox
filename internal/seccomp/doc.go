// Package seccomp compiles podman's default seccomp profile into a BPF
// filter for Apple container sandboxes, which run without the filter podman
// applies to every Linux sandbox.
//
// podman-default.json is common/pkg/seccomp/seccomp.json from
// github.com/containers/container-libs at tag common/v0.70.0 (the version
// podman 6.2.1 uses; git blob 5a99e98ed017e43a117785c192434c94002b06b3),
// Apache License 2.0, unmodified.
package seccomp

//go:generate go run gen_sysnum.go
