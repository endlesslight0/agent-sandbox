package setup

import (
	"io"
	"os"
	"strings"
	"testing"
)

// A prompt answer consumes its own line and nothing after it: the rest of
// stdin belongs to the next reader, which may read the descriptor directly
// (the hidden paste, or `claude setup-token` run with stdin attached by
// ExecCapture). A buffered read-ahead would swallow input already given.
func TestTerminalReadsNoFurtherThanTheAnswer(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	if _, err := w.WriteString("2\ny\nmy-name\nfor the next reader\n"); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	var out strings.Builder
	term := NewTerminal(r, &out)
	if n, err := term.Choose("pick", []string{"a", "b"}); err != nil || n != 1 {
		t.Fatalf("Choose = %d, %v", n, err)
	}
	if ok, err := term.Confirm("sure?", false); err != nil || !ok {
		t.Fatalf("Confirm = %v, %v", ok, err)
	}
	if s, err := term.Input("name", ""); err != nil || s != "my-name" {
		t.Fatalf("Input = %q, %v", s, err)
	}
	rest, err := io.ReadAll(r)
	if err != nil || string(rest) != "for the next reader\n" {
		t.Errorf("left on stdin = %q, %v; want the unread line", rest, err)
	}
}

// A last answer without a newline (stdin closed) is still read.
func TestTerminalReadsAnswerAtEOF(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	if _, err := w.WriteString("yes"); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	if ok, err := NewTerminal(r, io.Discard).Confirm("sure?", false); err != nil || !ok {
		t.Errorf("Confirm = %v, %v", ok, err)
	}
	if _, err := NewTerminal(r, io.Discard).Input("again", ""); err != io.EOF {
		t.Errorf("Input at EOF = %v, want io.EOF", err)
	}
}
