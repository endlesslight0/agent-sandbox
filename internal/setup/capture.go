package setup

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"sync"
)

// CaptureRunner runs a host command and returns its raw output. It is used
// for `claude setup-token`: the token must be saved, not displayed.
type CaptureRunner interface {
	Capture(ctx context.Context, name string, args ...string) (stdout, stderr []byte, err error)
}

// ExecCapture is the real CaptureRunner. Stdin stays attached for prompts.
// Stdout and stderr are streamed to Out/Err line by line with every token
// pattern replaced, while the raw bytes are kept for token extraction.
type ExecCapture struct {
	Out, Err io.Writer
}

// hiddenToken is what a token looks like on the terminal.
const hiddenToken = "sk-ant-oat01-…(hidden)"

// redactTokenRE is deliberately broader than the saved token pattern: any
// Anthropic-style token that reaches the terminal is hidden.
var redactTokenRE = regexp.MustCompile(`sk-ant-[A-Za-z0-9._-]+`)

func redactToken(s string) string { return redactTokenRE.ReplaceAllString(s, hiddenToken) }

func (c ExecCapture) Capture(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, nil, err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return nil, nil, err
	}
	cmd.Stdin = os.Stdin
	if err := cmd.Start(); err != nil {
		return nil, nil, err
	}
	out, errOut := c.Out, c.Err
	if out == nil {
		out = os.Stdout
	}
	if errOut == nil {
		errOut = os.Stderr
	}
	var rawOut, rawErr bytes.Buffer
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		streamRedacted(stdout, &rawOut, out)
	}()
	go func() {
		defer wg.Done()
		streamRedacted(stderr, &rawErr, errOut)
	}()
	wg.Wait()
	err = cmd.Wait()
	return rawOut.Bytes(), rawErr.Bytes(), err
}

// streamRedacted copies raw lines to buf and redacted lines to out. The
// command's token is never written to out.
func streamRedacted(r io.Reader, raw *bytes.Buffer, out io.Writer) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		raw.WriteString(line)
		raw.WriteByte('\n')
		fmt.Fprintln(out, redactToken(line))
	}
}

var tokenRE = regexp.MustCompile(`sk-ant-oat01-[A-Za-z0-9._-]+`)

// extractToken returns the first likely Claude token in captured output.
func extractToken(stdout, stderr []byte) (string, bool) {
	if m := tokenRE.Find(stdout); m != nil {
		return string(m), true
	}
	if m := tokenRE.Find(stderr); m != nil {
		return string(m), true
	}
	return "", false
}
