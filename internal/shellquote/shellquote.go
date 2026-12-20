// Package shellquote quotes arguments of the shell commands agent-sandbox
// prints for the user to copy (spec 13.2): undo commands, Keychain deletes.
package shellquote

import (
	"regexp"
	"strings"
)

var bare = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// Quote returns s as one shell word. Names made only of [A-Za-z0-9._-] stay
// bare; anything else is single-quoted, with each embedded single quote
// written as close-quote, backslash-quote, open-quote.
func Quote(s string) string {
	if bare.MatchString(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
