package setup

// Prompter is the interactive surface of setup. The real implementation uses
// a terminal and reads secrets with echo off; tests use a fake.
type Prompter interface {
	Printf(format string, args ...any)
	Confirm(question string, def bool) (bool, error)
	Choose(question string, options []string) (int, error)
	Input(question, def string) (string, error)
	Secret(question string) (string, error)
}
