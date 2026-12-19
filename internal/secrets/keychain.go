package secrets

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"syscall"

	"k8c.io/agent-sandbox/internal/config"
)

// defaultKeychainService is the generic-password service for the default
// ~/.config/agent-sandbox. Isolated config dirs use ServiceFor's suffixed
// name, so tests and throwaway setups never touch the real items.
const defaultKeychainService = "agent-sandbox"

// SecurityPath is the only Keychain CLI used.
const SecurityPath = "/usr/bin/security"

// Runner runs the security command. It is injected so tests never touch the
// real Keychain.
type Runner interface {
	Output(ctx context.Context, name string, args ...string) ([]byte, error)
	Input(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error)
}

// ExecRunner is the real Runner. It starts each command in a new session,
// without a controlling terminal: `security add-generic-password -w` reads
// the value from the terminal when it has one and ignores stdin, so in an
// interactive setup it would prompt the user instead of storing the value.
type ExecRunner struct{}

func command(ctx context.Context, name string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	return cmd
}

// CommandError carries the command's stderr without ever including stdin.
type CommandError struct {
	Err    error
	Stderr string
}

func (e *CommandError) Error() string {
	return fmt.Sprintf("%v: %s", e.Err, strings.TrimSpace(e.Stderr))
}

func (e *CommandError) Unwrap() error { return e.Err }

func (ExecRunner) Output(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := command(ctx, name, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return out, &CommandError{Err: err, Stderr: stderr.String()}
	}
	return out, nil
}

func (ExecRunner) Input(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
	cmd := command(ctx, name, args...)
	cmd.Stdin = bytes.NewReader(stdin)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return out, &CommandError{Err: err, Stderr: stderr.String()}
	}
	return out, nil
}

// KeychainStore stores each key as a generic password, account = key name.
type KeychainStore struct {
	Runner  Runner
	Service string
	// Prompt creates items with no trusted applications (-T ""), so every
	// read asks the user. Verified: plain Allow prompts each time; Always
	// Allow adds /usr/bin/security to the ACL and later reads are silent.
	Prompt bool
}

// NewKeychainStore builds a store. Real callers use ServiceFor; tests and
// isolated configs use a random or suffixed service.
func NewKeychainStore(r Runner, service string, prompt ...bool) *KeychainStore {
	s := &KeychainStore{Runner: r, Service: service}
	if len(prompt) > 0 {
		s.Prompt = prompt[0]
	}
	return s
}

func (s *KeychainStore) Name() string { return "keychain" }

func (s *KeychainStore) Keys(ctx context.Context) ([]string, error) {
	out, err := s.Runner.Output(ctx, SecurityPath, "dump-keychain")
	if err != nil {
		return nil, err
	}
	keys := parseKeychainDump(out, s.Service)
	// Refused like a secrets.env line (spec 3.2): a reserved name would
	// override the wrapper's own environment, and silently dropping it would
	// leave the user without the key and without a reason. Names only.
	for _, name := range keys {
		var err error
		if err = config.CheckEnvName(name); err == nil && config.ReservedEnv(name) {
			err = fmt.Errorf("%q is reserved; agent-sandbox sets it", name)
		}
		if err != nil {
			return nil, fmt.Errorf("keychain item %q (service %s): %w; delete it: security delete-generic-password -s %s -a %s",
				name, s.Service, err, shellQuote(s.Service), shellQuote(name))
		}
	}
	return keys, nil
}

// shellQuote quotes s for a copy-pasted shell command: bare when it is made
// only of safe characters, otherwise single-quoted.
func shellQuote(s string) string {
	if bareShellArg.MatchString(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

var bareShellArg = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

func (s *KeychainStore) Get(ctx context.Context, name string) (string, error) {
	if err := checkKey(name); err != nil {
		return "", err
	}
	out, err := s.Runner.Output(ctx, SecurityPath, "find-generic-password", "-s", s.Service, "-a", name, "-w")
	if err != nil {
		return "", err
	}
	value := strings.TrimSuffix(string(out), "\n")
	value = strings.TrimSuffix(value, "\r")
	if value == "" {
		return "", fmt.Errorf("%s is empty in the Keychain: %w", name, errEmptyItem)
	}
	return value, nil
}

// Set stores value under name and verifies it (spec 13.3). An existing item
// is read first and deleted before the add, so the new item always gets the
// ACL keychain_prompt selects (`-U` alone would keep the old item's ACL); if
// the add or the read-back fails, the bad item is deleted and the previous
// value, when there was one, is put back, so a failed replace never loses a
// working key. An existing item that cannot be read (the user denied access)
// is not replaced: it could not be restored.
func (s *KeychainStore) Set(ctx context.Context, name, value string) error {
	if err := checkKey(name); err != nil {
		return err
	}
	if config.ReservedEnv(name) {
		return fmt.Errorf("%s is reserved; agent-sandbox sets it", name)
	}
	if value == "" || strings.ContainsAny(value, "\r\n") {
		return fmt.Errorf("%s: value is empty or contains a newline", name)
	}
	old, err := s.Get(ctx, name)
	hadOld := err == nil
	if err != nil && !isNotFound(err) && !errors.Is(err, errEmptyItem) {
		return fmt.Errorf("reading the existing %s before replacing it (it is kept): %w; remove it first, or allow access", name, err)
	}
	if err := s.Remove(ctx, name); err != nil {
		return err
	}
	err = s.addVerified(ctx, name, value)
	if err == nil {
		return nil
	}
	// A half-written item must not stay: the next run would read it without
	// any read-back.
	cleanup := s.Remove(ctx, name)
	if !hadOld {
		return errors.Join(fmt.Errorf("the Keychain did not store %s; removed it, run `agent-sandbox setup` again: %w", name, err), cleanup)
	}
	if rerr := s.addVerified(ctx, name, old); rerr != nil {
		_ = s.Remove(ctx, name)
		return errors.Join(fmt.Errorf("the Keychain did not store %s, and restoring its previous value failed too; run `agent-sandbox setup` again: %w", name, err), cleanup, rerr)
	}
	return errors.Join(fmt.Errorf("the Keychain did not store %s; kept its previous value, run `agent-sandbox setup` again: %w", name, err), cleanup)
}

// addVerified adds the item and reads it back, comparing sha256.
func (s *KeychainStore) addVerified(ctx context.Context, name, value string) error {
	// `security add-generic-password -w` asks for the value and a retype on
	// stdin. Giving it once stores an empty item with exit 0 (verified), so
	// always send it twice and read the item back.
	stdin := []byte(value + "\n" + value + "\n")
	args := []string{"add-generic-password", "-U", "-s", s.Service, "-a", name, "-l", "agent-sandbox: " + name}
	if s.Prompt {
		// No trusted application: every read asks.
		args = append(args, "-T", "")
	}
	args = append(args, "-w")
	if _, err := s.Runner.Input(ctx, stdin, SecurityPath, args...); err != nil {
		return err
	}
	got, err := s.Get(ctx, name)
	if err != nil {
		return err
	}
	if sha256.Sum256([]byte(got)) != sha256.Sum256([]byte(value)) {
		return errors.New("the Keychain stored it incorrectly")
	}
	return nil
}

// errEmptyItem is an item that exists with an empty value: nothing to keep.
var errEmptyItem = errors.New("empty Keychain item")

// isNotFound reports a `security` "item could not be found" failure.
func isNotFound(err error) bool {
	return err != nil && strings.Contains(strings.ToLower(err.Error()), "could not be found")
}

func (s *KeychainStore) Remove(ctx context.Context, name string) error {
	if err := checkKey(name); err != nil {
		return err
	}
	_, err := s.Runner.Output(ctx, SecurityPath, "delete-generic-password", "-s", s.Service, "-a", name)
	if err == nil || isNotFound(err) {
		return nil
	}
	return err
}

// parseKeychainDump collects the acct names of generic-password items whose
// service is service. dump-keychain without -d prints no secrets.
func parseKeychainDump(out []byte, service string) []string {
	var keys []string
	seen := map[string]bool{}
	inItem := false
	class, svce, acct := "", "", ""
	flush := func() {
		if inItem && class == "genp" && svce == service && acct != "" && !seen[acct] {
			seen[acct] = true
			keys = append(keys, acct)
		}
	}
	for _, line := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(line, "keychain:") {
			flush()
			inItem = true
			class, svce, acct = "", "", ""
			continue
		}
		if !inItem {
			continue
		}
		switch {
		case strings.HasPrefix(line, "class: "):
			class = strings.Trim(strings.TrimSpace(strings.TrimPrefix(line, "class:")), `"'`)
		case strings.HasPrefix(line, `    "acct"<blob>=`):
			acct = blobValue(line)
		case strings.HasPrefix(line, `    "svce"<blob>=`):
			svce = blobValue(line)
		}
	}
	flush()
	sort.Strings(keys)
	return keys
}

func blobValue(line string) string {
	start := strings.LastIndex(line, `="`)
	if start < 0 {
		return ""
	}
	rest := line[start+2:]
	if !strings.HasSuffix(rest, `"`) {
		return ""
	}
	return strings.TrimSuffix(rest, `"`)
}
