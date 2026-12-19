package setup

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"golang.org/x/term"
)

// Terminal is the real Prompter. Secrets are read with echo off from In.
type Terminal struct {
	In  *os.File
	Out io.Writer
	in  *bufio.Reader
}

func NewTerminal(in *os.File, out io.Writer) *Terminal {
	return &Terminal{In: in, Out: out, in: bufio.NewReader(in)}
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
		line, err := t.in.ReadString('\n')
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
	line, err := t.in.ReadString('\n')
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
		line, err := t.in.ReadString('\n')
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
