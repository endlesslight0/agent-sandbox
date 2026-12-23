package app

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"

	"k8c.io/agent-sandbox/internal/config"
	"k8c.io/agent-sandbox/internal/credstore"

	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

// sessionProfile returns the credential profile this session uses: the
// --profile flag when given ("" disables the config's), else the config's
// profile key (spec 3.6).
func sessionProfile(o RunOptions, cfg config.Config) string {
	if o.ProfileSet {
		return o.Profile
	}
	return cfg.Profile
}

// loadProfile reads a credential profile from the keychain; "" means none.
func (e *env) loadProfile(ctx context.Context, name string) (map[string]string, error) {
	if name == "" {
		return nil, nil
	}
	if err := credstore.ValidateName(name); err != nil {
		return nil, err
	}
	open := e.openStore
	if open == nil {
		open = credstore.Open
	}
	st, err := open()
	if err != nil {
		return nil, fmt.Errorf("reading profile %s: %w", name, err)
	}
	return st.Get(ctx, name)
}

// profileKeys are the session's profile variable names, for the exec argv.
func (rs *runState) profileKeys() []string {
	return credstore.Keys(rs.profileEnv)
}

// LoginOptions are the login command's arguments.
type LoginOptions struct {
	Name   string // profile name; "" means the preset's name
	Preset string // preset to prompt for; "" means none, or the preset Name names
	Yes    bool   // replace an existing profile without asking
}

// Login creates or replaces a credential profile in the keychain (spec 3.6).
// When stdin is a terminal it prompts, with hidden input for values;
// otherwise it reads KEY=VALUE lines from stdin.
func Login(ctx context.Context, o LoginOptions, out io.Writer) error {
	st, err := credstore.Open()
	if err != nil {
		return err
	}
	var p prompter
	if term.IsTerminal(int(os.Stdin.Fd())) {
		w, closeW, err := promptWriter(term.IsTerminal(int(os.Stderr.Fd())), os.Stderr, openTTY)
		if err != nil {
			return err
		}
		defer closeW()
		p = newTermPrompter(os.Stdin, w)
	}
	return login(ctx, st, o, p, os.Stdin, out)
}

// promptWriter returns where login prompts go when stdin is a terminal. The
// mode follows stdin alone: reading a terminal stdin as KEY=VALUE lines would
// echo a pasted secret. Prompts go to stderr when it is a terminal, else to
// the controlling terminal (stderr redirected, e.g. 2>log); if that cannot be
// opened, login refuses instead of reading with echo on.
func promptWriter(stderrTTY bool, stderr io.Writer, open func() (io.WriteCloser, error)) (io.Writer, func(), error) {
	if stderrTTY {
		return stderr, func() {}, nil
	}
	tty, err := open()
	if err != nil {
		return nil, nil, fmt.Errorf("stdin is a terminal but stderr is not, and the terminal cannot be opened for the prompts (%w); pipe KEY=VALUE lines on stdin instead", err)
	}
	return tty, func() { _ = tty.Close() }, nil
}

func openTTY() (io.WriteCloser, error) {
	return os.OpenFile("/dev/tty", os.O_WRONLY, 0)
}

// Logout removes a credential profile from the keychain.
func Logout(ctx context.Context, name string, out io.Writer) error {
	st, err := credstore.Open()
	if err != nil {
		return err
	}
	if err := st.Remove(ctx, name); err != nil {
		return err
	}
	fmt.Fprintf(out, "removed profile %s\n", name)
	return nil
}

// Profiles lists the credential profiles and their variable names, never
// their values.
func Profiles(ctx context.Context, out io.Writer) error {
	st, err := credstore.Open()
	if err != nil {
		return err
	}
	return listProfiles(ctx, st, out)
}

func listProfiles(ctx context.Context, st *credstore.Store, out io.Writer) error {
	entries, err := st.List(ctx)
	if err != nil {
		return err
	}
	if len(entries) == 0 {
		fmt.Fprintf(out, "no profiles; create one with: agent-sandbox login %s\n", credstore.Presets[0].Name)
		return nil
	}
	tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "PROFILE\tVARIABLES")
	for _, e := range entries {
		vars := strings.Join(e.Keys, ", ")
		if e.Invalid {
			vars = "(invalid item; remove it with: agent-sandbox logout " + e.Name + ")"
		}
		fmt.Fprintf(tw, "%s\t%s\n", e.Name, vars)
	}
	return tw.Flush()
}

// prompter asks for login input on a terminal.
type prompter interface {
	// Line prompts and reads one visible line.
	Line(prompt string) (string, error)
	// Secret prompts and reads one line without echo.
	Secret(prompt string) (string, error)
}

var errLoginInterrupted = errors.New("interrupted; nothing saved")

// resolveLogin returns the profile name and preset login uses.
func resolveLogin(o LoginOptions) (string, *credstore.Preset, error) {
	name := o.Name
	if o.Preset != "" {
		p, ok := credstore.LookupPreset(o.Preset)
		if !ok {
			return "", nil, fmt.Errorf("unknown preset %q; presets: %s", o.Preset, strings.Join(credstore.PresetNames(), ", "))
		}
		if name == "" {
			name = p.Name
		}
		return name, &p, credstore.ValidateName(name)
	}
	if name == "" {
		return "", nil, fmt.Errorf("name a profile or pass --preset (%s)", strings.Join(credstore.PresetNames(), ", "))
	}
	if p, ok := credstore.LookupPreset(name); ok {
		return name, &p, nil
	}
	return name, nil, credstore.ValidateName(name)
}

// login is Login with its keychain, prompter and streams injected. p is nil
// when there is no terminal: in is then read as KEY=VALUE lines.
func login(ctx context.Context, st *credstore.Store, o LoginOptions, p prompter, in io.Reader, out io.Writer) error {
	name, preset, err := resolveLogin(o)
	if err != nil {
		return err
	}
	exists, oldKeys, err := st.Exists(ctx, name)
	if err != nil {
		return err
	}
	var env map[string]string
	if p == nil {
		// Nobody to ask: replacing stored credentials needs --yes.
		if exists && !o.Yes {
			return fmt.Errorf("profile %s exists (%s); pass --yes to replace it", name, strings.Join(oldKeys, ", "))
		}
		if env, err = parseEnvLines(in); err != nil {
			return err
		}
	} else {
		if exists && !o.Yes {
			ok, err := confirmLine(p, fmt.Sprintf("Profile %s exists with %s. Replace it? [y/N] ", name, strings.Join(oldKeys, ", ")))
			if err != nil {
				return err
			}
			if !ok {
				return errors.New("nothing changed")
			}
		}
		if env, err = promptEnv(p, preset, out); err != nil {
			return err
		}
	}
	if len(env) == 0 {
		return errors.New("no variables given; nothing saved")
	}
	if err := credstore.ValidateEnv(env); err != nil {
		return err
	}
	if err := st.Set(ctx, name, env); err != nil {
		return err
	}
	verb := "saved"
	if exists {
		verb = "replaced"
	}
	fmt.Fprintf(out, "%s profile %s (%s)\nuse it with: agent-sandbox --profile %s, or profile = %q in the config\n", verb, name, strings.Join(credstore.Keys(env), ", "), name, name)
	return nil
}

func confirmLine(p prompter, prompt string) (bool, error) {
	line, err := p.Line(prompt)
	if err != nil {
		return false, err
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		return true, nil
	}
	return false, nil
}

// promptEnv asks for the preset's variables and then any others. Values are
// read without echo; an empty value skips a variable.
func promptEnv(p prompter, preset *credstore.Preset, out io.Writer) (map[string]string, error) {
	env := map[string]string{}
	if preset != nil {
		fmt.Fprintf(out, "%s\nPress Enter to skip a variable.\n", preset.Help)
		for _, v := range preset.Vars {
			val, err := p.Secret(fmt.Sprintf("%s (%s): ", v.Key, v.Help))
			if err != nil {
				return nil, err
			}
			if val = strings.TrimSpace(val); val != "" {
				env[v.Key] = val
			}
		}
	}
	for {
		key, err := p.Line("Additional variable name (Enter to finish): ")
		if err != nil {
			return nil, err
		}
		key = strings.TrimSpace(key)
		if key == "" {
			return env, nil
		}
		if err := config.CheckEnvKey(key); err != nil {
			fmt.Fprintf(out, "%v\n", err)
			continue
		}
		val, err := p.Secret(fmt.Sprintf("%s value: ", key))
		if err != nil {
			return nil, err
		}
		if val = strings.TrimSpace(val); val == "" {
			fmt.Fprintf(out, "empty value; %s skipped\n", key)
			continue
		}
		env[key] = val
	}
}

// parseEnvLines reads KEY=VALUE lines for a non-interactive login. Blank
// lines and lines starting with # are skipped; keys and values are trimmed.
// Errors name the line, never its value.
func parseEnvLines(r io.Reader) (map[string]string, error) {
	env := map[string]string{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 4096), credstore.MaxSize*2)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if !ok {
			return nil, fmt.Errorf("stdin line %d: want KEY=VALUE", n)
		}
		if err := config.CheckEnvKey(k); err != nil {
			return nil, fmt.Errorf("stdin line %d: %w", n, err)
		}
		if _, dup := env[k]; dup {
			return nil, fmt.Errorf("stdin line %d: %s is set twice", n, k)
		}
		env[k] = v
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("reading stdin: %w", err)
	}
	return env, nil
}

// termPrompter prompts on a terminal.
type termPrompter struct {
	in  *os.File
	r   *bufio.Reader
	out io.Writer
}

func newTermPrompter(in *os.File, out io.Writer) *termPrompter {
	return &termPrompter{in: in, r: bufio.NewReader(in), out: out}
}

func (t *termPrompter) Line(prompt string) (string, error) {
	fmt.Fprint(t.out, prompt)
	// EOF (Ctrl-D) ends the input like an empty line.
	line, err := t.r.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// secretSignals end hidden input. Keyboard signals keep working (ISIG stays
// on), but none may stop or kill the process while echo is off: Ctrl-\
// (SIGQUIT) would dump and exit, Ctrl-Z (SIGTSTP) would suspend, both leaving
// the shell blind. Each aborts the login instead.
var secretSignals = []os.Signal{syscall.SIGINT, syscall.SIGQUIT, syscall.SIGTSTP, syscall.SIGTERM, syscall.SIGHUP}

// Secret reads one line without echo. This goroutine alone changes the
// terminal: the signals are caught before echo goes off, and echo is restored
// on every return, so no signal can land between a reader turning echo off
// and the restore (term.ReadPassword in another goroutine could).
func (t *termPrompter) Secret(prompt string) (string, error) {
	fd := int(t.in.Fd())
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, secretSignals...)
	defer signal.Stop(sigs)
	restore, err := noEcho(fd)
	if err != nil {
		return "", err
	}
	defer restore()
	fmt.Fprint(t.out, prompt)
	type result struct {
		line string
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		// Through the same buffered reader as Line, so no input is lost
		// between the two. A reader still blocked after an interrupt is
		// abandoned: login then returns and the process exits.
		line, err := t.r.ReadString('\n')
		ch <- result{line, err}
	}()
	select {
	case r := <-ch:
		fmt.Fprintln(t.out)
		if r.err != nil && !errors.Is(r.err, io.EOF) {
			return "", r.err
		}
		return strings.TrimRight(r.line, "\r\n"), nil
	case <-sigs:
		fmt.Fprintln(t.out)
		return "", errLoginInterrupted
	}
}

// noEcho turns echo off on the terminal fd, keeping line editing (ICANON) and
// keyboard signals (ISIG), and returns the function that restores the
// previous settings.
func noEcho(fd int) (func(), error) {
	old, err := unix.IoctlGetTermios(fd, ioctlGetTermios)
	if err != nil {
		return nil, err
	}
	t := *old
	t.Lflag &^= unix.ECHO
	t.Lflag |= unix.ICANON | unix.ISIG
	t.Iflag |= unix.ICRNL
	if err := unix.IoctlSetTermios(fd, ioctlSetTermios, &t); err != nil {
		return nil, err
	}
	return func() { _ = unix.IoctlSetTermios(fd, ioctlSetTermios, old) }, nil
}
