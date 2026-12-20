package selfbin

import (
	"errors"
	"os"
	"runtime"
	"runtime/debug"
	"strings"
	"testing"
)

func TestCgoErrorHintByPlatform(t *testing.T) {
	linux := cgoError("linux").Error()
	if !strings.Contains(linux, "CGO_ENABLED=0 go install k8c.io/agent-sandbox/cmd/agent-sandbox@main") {
		t.Errorf("linux hint = %q", linux)
	}
	mac := cgoError("darwin").Error()
	for _, want := range []string{"make install", "make build", "release"} {
		if !strings.Contains(mac, want) {
			t.Errorf("darwin hint %q lacks %q", mac, want)
		}
	}
	if strings.Contains(mac, "go install") {
		t.Errorf("darwin hint suggests go install, which has no embedded guest binary: %q", mac)
	}
}

func TestCheckStaticRefusesCgo(t *testing.T) {
	bi := &debug.BuildInfo{Settings: []debug.BuildSetting{{Key: "CGO_ENABLED", Value: "1"}}}
	err := checkStatic(bi)
	if err == nil || !errors.Is(err, ErrCgo) {
		t.Fatalf("checkStatic = %v, want ErrCgo", err)
	}
	if got, want := ErrCgo.Error(), cgoError(runtime.GOOS).Error(); got != want {
		t.Errorf("ErrCgo = %q, want %q", got, want)
	}
	ok := &debug.BuildInfo{Settings: []debug.BuildSetting{{Key: "CGO_ENABLED", Value: "0"}}}
	if err := checkStatic(ok); err != nil {
		t.Errorf("static build refused: %v", err)
	}
}

// The check reads build info from executable bytes the same way the running
// binary reports it, so the embedded guest binary can be checked on macOS.
func TestCheckStaticBytesMatchesRunningBinary(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		t.Skip("no build info")
	}
	if got, want := checkStaticBytes(b), checkStatic(bi); !errors.Is(got, want) && (got != nil || want != nil) {
		t.Errorf("checkStaticBytes = %v, checkStatic = %v", got, want)
	}
	if err := checkStaticBytes([]byte("not an executable")); err == nil {
		t.Error("unreadable guest binary accepted")
	}
}
