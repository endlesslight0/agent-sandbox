package setup

import (
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"golang.org/x/term"
)

// Terminal is the real Prompter. Secrets are read with echo off from In.
// Answers are read from In unbuffered, one byte at a time up to the newline:
// what follows belongs to the next reader, which may read In directly (the
// hidden paste, or a command ExecCapture runs with stdin attached), so no
// read-ahead may hold input the user already gave.
type Terminal struct {
	In  *os.File
	Out io.Writer
}

func NewTerminal(in *os.File, out io.Writer) *Terminal {
	return &Terminal{In: in, Out: out}
}

// readLine reads up to and including the next newline. At end of input it
// returns what it read with io.EOF.
func (t *Terminal) readLine() (string, error) {
	var line []byte
	var b [1]byte
	for {
		n, err := t.In.Read(b[:])
		if n == 1 {
			line = append(line, b[0])
			if b[0] == '\n' {
				return string(line), nil
			}
		}
		if err != nil {
			return string(line), err
		}
	}
}

func (t *Terminal) Printf(format string, args ...any) {
	fmt.Fprintf(t.Out, format+"\n", args...)
}

func (t *Terminal) Confirm(question string, def bool) (bool, error) {
	for {
		hint := " [y/N] "
		if def {
			hint = " [Y/n] "
		}
		fmt.Fprint(t.Out, question+hint)
		line, err := t.readLine()
		if err != nil && line == "" {
			return false, err
		}
		switch strings.ToLower(strings.TrimSpace(line)) {
		case "":
			return def, nil
		case "y", "yes":
			return true, nil
		case "n", "no":
			return false, nil
		}
	}
}

func (t *Terminal) Input(question, def string) (string, error) {
	fmt.Fprint(t.Out, question)
	if def != "" {
		fmt.Fprintf(t.Out, " [%s]", def)
	}
	fmt.Fprint(t.Out, ": ")
	line, err := t.readLine()
	if err != nil && line == "" {
		return "", err
	}
	if ans := strings.TrimSpace(line); ans != "" {
		return ans, nil
	}
	return def, nil
}

func (t *Terminal) Choose(question string, options []string) (int, error) {
	for {
		fmt.Fprintln(t.Out, question)
		for i, o := range options {
			fmt.Fprintf(t.Out, "  %d) %s\n", i+1, o)
		}
		fmt.Fprint(t.Out, "choice: ")
		line, err := t.readLine()
		if err != nil && line == "" {
			return 0, err
		}
		n, err := strconv.Atoi(strings.TrimSpace(line))
		if err == nil && n >= 1 && n <= len(options) {
			return n - 1, nil
		}
	}
}

func (t *Terminal) Secret(question string) (string, error) {
	fmt.Fprint(t.Out, question)
	b, err := term.ReadPassword(int(t.In.Fd()))
	fmt.Fprintln(t.Out)
	if err != nil {
		return "", err
	}
	return string(b), nil
}
