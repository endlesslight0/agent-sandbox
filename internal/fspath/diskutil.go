package fspath

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
)

// ParseDiskutilInfo extracts the string values of the top-level dictionary
// from `diskutil info -plist` output. Keys inside nested dicts or arrays (for
// example APFSPhysicalStores) are ignored, so they can never override a
// top-level key, and a top-level key whose value is not a string has no
// entry. Only the keys needed by setup are read; no values are written or
// cached anywhere.
func ParseDiskutilInfo(data []byte) (map[string]string, error) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	out := map[string]string{}
	key := ""
	// depth counts the open dict and array elements; the top-level
	// dictionary's own entries are at depth 1.
	depth := 0
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.EndElement:
			if t.Name.Local == "dict" || t.Name.Local == "array" {
				depth--
			}
		case xml.StartElement:
			switch t.Name.Local {
			case "dict", "array":
				depth++
				if depth > 1 {
					key = "" // a container value: the key has no string
				}
			case "key":
				var s string
				if err := dec.DecodeElement(&s, &t); err != nil {
					return nil, err
				}
				if depth == 1 {
					key = s
				}
			case "string":
				var s string
				if err := dec.DecodeElement(&s, &t); err != nil {
					return nil, err
				}
				if depth == 1 && key != "" {
					out[key] = s
				}
				if depth == 1 {
					key = ""
				}
			case "plist":
			default:
				// <true/>, <integer>, <data>, ...: not a string value.
				if depth == 1 {
					key = ""
				}
				if err := dec.Skip(); err != nil {
					return nil, err
				}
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
		return "", errors.New("diskutil info has no APFSContainerReference")
	}
	return ref, nil
}
