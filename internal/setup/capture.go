package setup

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"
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

// streamRedacted copies raw bytes to buf and redacted output to out. It
// writes complete lines immediately, flushes a safe partial line after a
// short idle period (so a prompt without a newline is visible), and holds
// back any suffix that could become a token.
func streamRedacted(r io.Reader, raw *bytes.Buffer, out io.Writer) {
	st := newStreamState(out)
	defer st.close()
	buf := make([]byte, 32*1024)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			raw.Write(buf[:n])
			st.writeChunk(buf[:n])
		}
		if err != nil {
			return
		}
	}
}

const idleFlush = 200 * time.Millisecond

var trailingTokenRE = regexp.MustCompile(`sk-ant-[A-Za-z0-9._-]+$`)

type streamState struct {
	mu     sync.Mutex
	out    io.Writer
	buf    string
	timer  *time.Timer
	closed bool
}

func newStreamState(out io.Writer) *streamState {
	s := &streamState{out: out}
	s.timer = time.AfterFunc(idleFlush, s.flushIdle)
	return s
}

func (s *streamState) writeChunk(p []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	s.buf += string(p)
	for {
		i := strings.IndexByte(s.buf, '\n')
		if i < 0 {
			break
		}
		line := s.buf[:i+1]
		s.buf = s.buf[i+1:]
		_, _ = io.WriteString(s.out, redactToken(line))
	}
	s.timer.Reset(idleFlush)
}

func (s *streamState) flushIdle() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.buf == "" {
		return
	}
	show, hold := safeSplit(s.buf)
	if show != "" {
		_, _ = io.WriteString(s.out, redactToken(show))
	}
	s.buf = hold
}

func (s *streamState) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	s.closed = true
	s.timer.Stop()
	if s.buf != "" {
		_, _ = io.WriteString(s.out, redactToken(s.buf))
		s.buf = ""
	}
}

// safeSplit returns the part of s that is safe to print and the trailing
// fragment that could be the start of a token. It holds a suffix that is a
// prefix of "sk-ant-" and an unterminated "sk-ant-…" run.
func safeSplit(s string) (show, hold string) {
	holdLen := 0
	for i := 0; i <= len(s); i++ {
		if strings.HasPrefix("sk-ant-", s[i:]) {
			holdLen = len(s) - i
			break
		}
	}
	if loc := trailingTokenRE.FindStringIndex(s); loc != nil && len(s)-loc[0] > holdLen {
		holdLen = len(s) - loc[0]
	}
	if holdLen > len(s) {
		holdLen = len(s)
	}
	return s[:len(s)-holdLen], s[len(s)-holdLen:]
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
