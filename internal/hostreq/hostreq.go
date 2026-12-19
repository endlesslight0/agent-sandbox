// Package hostreq holds the Apple container engine's host requirements and
// the one version parser shared by the engine check
// (applecontainer.Client.Check) and `agent-sandbox doctor` (spec 13.1), so
// the two can never disagree about a version.
package hostreq

import (
	"strconv"
	"strings"
)

// MinMacOSMajor is the oldest macOS major version Apple container supports.
const MinMacOSMajor = 26

// MinContainer is the oldest Apple container CLI this code was verified
// against; the spec records 1.7.1. It is the only place the version is
// written: ContainerOK parses it, so the check and every message agree.
const MinContainer = "1.7.0"

// Parse reads major.minor from v, which may be bare ("26.7.3", "1.8.0") or
// embedded in text ("Version 26.7.3 (Build 25G342)"): the first
// whitespace-separated field whose first dotted part is a number is used. A
// missing minor is 0; a minor that is present but not a number makes the
// version unparsable (fail closed).
func Parse(v string) (major, minor int, ok bool) {
	for _, f := range strings.Fields(v) {
		parts := strings.SplitN(f, ".", 3)
		maj, err := strconv.Atoi(parts[0])
		if err != nil || maj < 0 {
			continue
		}
		if len(parts) == 1 {
			return maj, 0, true
		}
		min, err := strconv.Atoi(parts[1])
		if err != nil || min < 0 {
			return 0, 0, false
		}
		return maj, min, true
	}
	return 0, 0, false
}

// AtLeast reports whether v parses and is >= wantMajor.wantMinor.
func AtLeast(v string, wantMajor, wantMinor int) bool {
	maj, min, ok := Parse(v)
	if !ok {
		return false
	}
	return maj > wantMajor || (maj == wantMajor && min >= wantMinor)
}

// MacOSOK reports whether v is a supported macOS version.
func MacOSOK(v string) bool { return AtLeast(v, MinMacOSMajor, 0) }

// ContainerOK reports whether v is a supported Apple container CLI version.
func ContainerOK(v string) bool {
	maj, min, ok := Parse(MinContainer)
	return ok && AtLeast(v, maj, min)
}
