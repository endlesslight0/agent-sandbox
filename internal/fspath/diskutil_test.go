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

// Only the top-level dictionary's string values count: a key inside a nested
// dict or array never overrides a top-level one, and a top-level key whose
// value is not a string has no entry.
func TestParseDiskutilInfoIgnoresNestedValues(t *testing.T) {
	plist := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
	<key>APFSContainerReference</key>
	<string>disk3</string>
	<key>Flag</key>
	<true/>
	<key>APFSPhysicalStores</key>
	<array>
		<dict>
			<key>APFSPhysicalStore</key>
			<string>disk0s2</string>
			<key>APFSContainerReference</key>
			<string>disk9</string>
		</dict>
	</array>
	<key>List</key>
	<array>
		<string>z</string>
	</array>
	<key>FilesystemType</key>
	<string>apfs</string>
</dict>
</plist>`)
	m, err := ParseDiskutilInfo(plist)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"APFSContainerReference": "disk3", "FilesystemType": "apfs"}
	if len(m) != len(want) {
		t.Errorf("info = %+v, want %+v", m, want)
	}
	for k, v := range want {
		if m[k] != v {
			t.Errorf("%s = %q, want %q (info %+v)", k, m[k], v, m)
		}
	}
}
