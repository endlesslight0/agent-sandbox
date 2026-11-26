package fspath

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseDiskutilInfoFixture(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "diskutil-root.plist"))
	if err != nil {
		t.Fatal(err)
	}
	ref, err := ParseAPFSContainer(b)
	if err != nil || ref != "disk6" {
		t.Errorf("container = %q, %v", ref, err)
	}
	m, err := ParseDiskutilInfo(b)
	if err != nil || m["FilesystemType"] != "apfs" {
		t.Errorf("info = %+v, %v", m, err)
	}
}
