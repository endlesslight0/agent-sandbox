package shellquote

import "testing"

func TestQuote(t *testing.T) {
	for in, want := range map[string]string{
		"Code":            "Code",
		"a.b_c-1":         "a.b_c-1",
		"MY KEY":          "'MY KEY'",
		"it's":            `'it'\''s'`,
		"/Volumes/My Vol": "'/Volumes/My Vol'",
		"":                "''",
		"$(x)":            "'$(x)'",
	} {
		if got := Quote(in); got != want {
			t.Errorf("Quote(%q) = %s, want %s", in, got, want)
		}
	}
}
