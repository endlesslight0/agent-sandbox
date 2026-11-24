package setup

import "strings"

// SummaryItem is one thing setup wrote.
type SummaryItem struct {
	What string
	Undo string
}

// Summary collects what this run wrote, for the final block. It holds no
// secret values, only paths and key names.
type Summary struct {
	items []SummaryItem
}

// Add records a write and how to undo it.
func (s *Summary) Add(what, undo string) {
	if s == nil {
		return
	}
	s.items = append(s.items, SummaryItem{What: what, Undo: undo})
}

// Render returns the final summary.
func (s *Summary) Render() string {
	var b strings.Builder
	b.WriteString("Summary\n")
	if s == nil || len(s.items) == 0 {
		b.WriteString("  Nothing was written.\n")
	} else {
		for _, it := range s.items {
			b.WriteString("  " + it.What + "\n")
			b.WriteString("    undo: " + it.Undo + "\n")
		}
	}
	b.WriteString("Note: Claude project trust is not seeded; the first interactive `claude` in a project asks once,\n")
	b.WriteString("      and `claude -p` never asks.\n")
	b.WriteString("Next: cd <project> && agent-sandbox\n")
	return b.String()
}
