package setup

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
)

// neutralDir is the working directory of every host command setup and
// doctor run (`claude setup-token`, `opencode debug paths`, sqlite3,
// diskutil, container). The process cwd is normally the agent-writable
// project, whose files a host tool might read as configuration; `/` holds
// nothing a session can write.
const neutralDir = "/"

// CaptureRunner runs a host command and returns its raw output. It is used
// for `claude setup-token`: the token must be saved, not displayed.
type CaptureRunner interface {
	Capture(ctx context.Context, name string, args ...string) (stdout, stderr []byte, err error)
}

// ExecCapture is the real CaptureRunner. Stdin stays attached so the user can
// paste a sign-in code. Stdout and stderr are captured, never echoed (spec
// 13.3): the only thing written to Out is an allowlisted sign-in link found
// in the output (signInLinks), so a user whose browser did not open can
// still sign in. The caller prints the instructions and the success line.
type ExecCapture struct {
	Out io.Writer
}

func (c ExecCapture) Capture(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = neutralDir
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
	out := c.Out
	if out == nil {
		out = os.Stdout
	}
	links := &linkPrinter{out: out, seen: map[string]bool{}}
	var rawOut, rawErr bytes.Buffer
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		links.scan(io.TeeReader(stdout, &rawOut))
	}()
	go func() {
		defer wg.Done()
		links.scan(io.TeeReader(stderr, &rawErr))
	}()
	wg.Wait()
	err = cmd.Wait()
	return rawOut.Bytes(), rawErr.Bytes(), err
}

// linkPrinter prints each allowlisted sign-in link once.
type linkPrinter struct {
	mu   sync.Mutex
	out  io.Writer
	seen map[string]bool
}

// scan reads r line by line (the raw bytes are kept by the caller's tee) and
// prints sign-in links. A line longer than the scanner buffer is dropped,
// never printed; the rest is still drained so the child does not block.
func (l *linkPrinter) scan(r io.Reader) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 64*1024)
	for sc.Scan() {
		for _, link := range signInLinks(sc.Text()) {
			l.mu.Lock()
			if !l.seen[link] {
				l.seen[link] = true
				_, _ = io.WriteString(l.out, "  Sign-in link (if no browser opened): "+link+"\n")
			}
			l.mu.Unlock()
		}
	}
	_, _ = io.Copy(io.Discard, r)
}

// urlRE stops at whitespace, quotes, angle brackets and control characters
// (ANSI/OSC 8 escapes), so a styled or hyperlinked URL is found bare.
var urlRE = regexp.MustCompile(`https://[^\s"'<>\x00-\x1f\x7f]+`)

// signInHosts are the hosts whose links may be shown. Anything else the
// host tool prints stays hidden.
var signInHosts = []string{"claude.ai", "claude.com", "anthropic.com"}

// signInLinks returns the https links in line that point at a sign-in host
// (the host itself or a subdomain), carry no user info and contain no
// Anthropic token pattern. Only these are ever shown from captured output.
func signInLinks(line string) []string {
	var links []string
	for _, raw := range urlRE.FindAllString(line, -1) {
		if strings.Contains(strings.ToLower(raw), "sk-ant") {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "https" || u.User != nil || u.Port() != "" {
			continue
		}
		host := strings.ToLower(u.Hostname())
		for _, h := range signInHosts {
			if host == h || strings.HasSuffix(host, "."+h) {
				links = append(links, raw)
				break
			}
		}
	}
	return links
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
