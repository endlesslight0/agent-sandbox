package fspath

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
)

// ParseDiskutilInfo extracts the top-level string keys from `diskutil info
// -plist` output. Only the keys needed by setup are read; no values are
// written or cached anywhere.
func ParseDiskutilInfo(data []byte) (map[string]string, error) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	out := map[string]string{}
	key := ""
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		start, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		switch start.Name.Local {
		case "key":
			var s string
			if err := dec.DecodeElement(&s, &start); err != nil {
				return nil, err
			}
			key = s
		case "string":
			var s string
			if err := dec.DecodeElement(&s, &start); err != nil {
				return nil, err
			}
			if key != "" {
				out[key] = s
				key = ""
			}
		}
	}
	return out, nil
}

// ParseAPFSContainer returns APFSContainerReference from diskutil info.
func ParseAPFSContainer(data []byte) (string, error) {
	m, err := ParseDiskutilInfo(data)
	if err != nil {
		return "", err
	}
	ref := m["APFSContainerReference"]
	if ref == "" {
		return "", fmt.Errorf("diskutil info has no APFSContainerReference")
	}
	return ref, nil
}
