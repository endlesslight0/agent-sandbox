package hostgit

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
)

// Runner runs host git hardened (spec 5.4): no system config, no prompts,
// no hooks, no fsmonitor, and none of the caller's GIT_* variables. It is
// used for the user's own repository, but some commands run in worktrees
// the agent controls.
type Runner struct {
	Bin string // default "git"
}

// ExitError is a git command that exited non-zero.
type ExitError struct {
	Args   []string
	Code   int
	Stderr string
}

func (e *ExitError) Error() string {
	return fmt.Sprintf("git %s: exit %d: %s", strings.Join(e.Args, " "), e.Code, strings.TrimSpace(e.Stderr))
}

// Args returns the full argv (without the binary) for running args in dir.
func Args(dir string, args ...string) []string {
	return append([]string{"-C", dir, "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false"}, args...)
}

// CommandEnv returns the environment for host git: env without GIT_* variables,
// plus GIT_CONFIG_NOSYSTEM=1 and GIT_TERMINAL_PROMPT=0.
func CommandEnv(env []string) []string {
	var out []string
	for _, kv := range env {
		if !strings.HasPrefix(kv, "GIT_") {
			out = append(out, kv)
		}
	}
	return append(out, "GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0")
}

// RunWithoutFilters is Run with every filter driver configured for dir
// (repository, worktree, global and included config) disabled, for commands
// that read work-tree content, such as status, on a repository that is not
// trusted yet: a driver's clean, smudge or process command would run on the
// host. A driver name that cannot be overridden on the command line fails
// closed.
func (r Runner) RunWithoutFilters(ctx context.Context, dir string, args ...string) ([]byte, error) {
	overrides, err := r.noFilters(ctx, dir)
	if err != nil {
		return nil, err
	}
	return r.Run(ctx, dir, append(overrides, args...)...)
}

// StreamWithoutFilters is RunWithoutFilters writing stdout to w as git
// produces it instead of buffering it, for output whose size the (agent
// writable) repository controls, such as status of an untracked tree.
func (r Runner) StreamWithoutFilters(ctx context.Context, dir string, w io.Writer, args ...string) error {
	overrides, err := r.noFilters(ctx, dir)
	if err != nil {
		return err
	}
	return r.run(ctx, dir, w, append(overrides, args...))
}

// noFilters returns the -c arguments that disable every filter driver
// configured for dir.
func (r Runner) noFilters(ctx context.Context, dir string) ([]string, error) {
	out, err := r.Run(ctx, dir, "config", "--null", "--name-only", "--get-regexp", `^filter\.`)
	if ee, ok := errors.AsType[*ExitError](err); ok && ee.Code == 1 {
		out, err = nil, nil // no filter configured
	}
	if err != nil {
		return nil, err
	}
	return filterOverrides(out)
}

// filterOverrides turns NUL-separated filter.<name>.<key> config names into
// -c arguments that empty each driver's commands and clear required (an
// empty command is no filter; required would make it fatal).
func filterOverrides(names []byte) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for key := range strings.SplitSeq(string(names), "\x00") {
		if key == "" {
			continue
		}
		sub, ok := strings.CutPrefix(key, "filter.")
		i := strings.LastIndexByte(sub, '.')
		if !ok || i < 0 {
			continue // [filter] without a driver name configures nothing
		}
		name := sub[:i]
		if seen[name] {
			continue
		}
		seen[name] = true
		if strings.ContainsAny(name, "=\n") {
			return nil, fmt.Errorf("git filter driver %q cannot be disabled on the command line; remove it from the git config", name)
		}
		for _, k := range []string{"clean=", "smudge=", "process=", "required=false"} {
			out = append(out, "-c", "filter."+name+"."+k)
		}
	}
	return out, nil
}

// Run runs git args in dir and returns stdout. A non-zero exit is *ExitError.
func (r Runner) Run(ctx context.Context, dir string, args ...string) ([]byte, error) {
	var out bytes.Buffer
	err := r.run(ctx, dir, &out, args)
	return out.Bytes(), err
}

func (r Runner) run(ctx context.Context, dir string, stdout io.Writer, args []string) error {
	bin := r.Bin
	if bin == "" {
		bin = "git"
	}
	cmd := exec.CommandContext(ctx, bin, Args(dir, args...)...)
	cmd.Env = CommandEnv(os.Environ())
	var stderr bytes.Buffer
	cmd.Stdout = stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if ee, ok := errors.AsType[*exec.ExitError](err); ok {
		return &ExitError{Args: args, Code: ee.ExitCode(), Stderr: stderr.String()}
	}
	return err
}
