package credstore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/zalando/go-keyring"
)

// Service is the keychain service every profile item is stored under; the
// item's account (user) is the profile name.
const Service = "agent-sandbox"

// MaxSize bounds a profile's encoded record. macOS limits service, account
// and password together to about 3000 bytes, and go-keyring base64-encodes
// the password (4/3), so 2048 bytes keeps a margin on every host.
const MaxSize = 2048

// DefaultTimeout bounds one keychain call. It is generous: the Secret Service
// may show an unlock prompt and go-keyring waits for it without a deadline.
const DefaultTimeout = 2 * time.Minute

var (
	// ErrNotFound is returned for a profile that does not exist.
	ErrNotFound = errors.New("profile not found")
	// ErrInvalid is returned for a keychain item under Service that is not a
	// valid profile record.
	ErrInvalid = errors.New("invalid profile")
)

// Backend is the keychain the store talks to: go-keyring's API. Tests pass an
// in-memory implementation; go-keyring's own package-level mock is never used.
type Backend interface {
	Set(service, user, secret string) error
	Get(service, user string) (string, error)
	Delete(service, user string) error
	ListUsers(service string) ([]string, error)
}

// Store reads and writes profiles.
type Store struct {
	B Backend
	// Timeout bounds each backend call; zero means DefaultTimeout.
	Timeout time.Duration
	// Hint is appended to backend errors: how to make the keychain available
	// or what to use instead. It never contains values.
	Hint string
}

// Entry is one listed profile: its name and variable names, never values.
// Invalid marks an item that is not a valid profile record (remove it with
// logout).
type Entry struct {
	Name    string
	Keys    []string
	Invalid bool
}

// record is the stored secret of one profile.
type record struct {
	Version int               `json:"version"`
	Env     map[string]string `json:"env"`
}

const recordVersion = 1

func encode(env map[string]string) (string, error) {
	b, err := json.Marshal(record{Version: recordVersion, Env: env})
	if err != nil {
		return "", err
	}
	if len(b) > MaxSize {
		return "", fmt.Errorf("the profile is too large for the keychain: %d bytes encoded, at most %d", len(b), MaxSize)
	}
	return string(b), nil
}

func decode(name, s string) (map[string]string, error) {
	var r record
	if err := json.Unmarshal([]byte(s), &r); err != nil {
		// The JSON error could quote part of the secret: do not wrap it.
		return nil, fmt.Errorf("%w %s: the keychain item is not an agent-sandbox profile", ErrInvalid, name)
	}
	if r.Version != recordVersion {
		return nil, fmt.Errorf("%w %s: unsupported record version %d", ErrInvalid, name, r.Version)
	}
	if err := ValidateEnv(r.Env); err != nil {
		return nil, fmt.Errorf("%w %s: %w", ErrInvalid, name, err)
	}
	return r.Env, nil
}

// call runs f with the store's timeout and ctx. go-keyring takes no context
// and can block on a prompt indefinitely, so f runs in its own goroutine,
// which is abandoned on timeout; the CLI process is short-lived.
func call[T any](ctx context.Context, s *Store, f func() (T, error)) (T, error) {
	timeout := s.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	type result struct {
		v   T
		err error
	}
	ch := make(chan result, 1)
	go func() {
		v, err := f()
		ch <- result{v, err}
	}()
	t := time.NewTimer(timeout)
	defer t.Stop()
	var zero T
	select {
	case r := <-ch:
		return r.v, r.err
	case <-ctx.Done():
		return zero, ctx.Err()
	case <-t.C:
		return zero, fmt.Errorf("the keychain did not answer within %s", timeout)
	}
}

func (s *Store) wrap(err error) error {
	if err == nil || errors.Is(err, ErrNotFound) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	if s.Hint == "" {
		return fmt.Errorf("keychain: %w", err)
	}
	return fmt.Errorf("keychain: %w (%s)", err, s.Hint)
}

func notFound(name string) error {
	return fmt.Errorf("%w: %s; create it with: agent-sandbox login %s", ErrNotFound, name, name)
}

// Get returns a profile's variables.
func (s *Store) Get(ctx context.Context, name string) (map[string]string, error) {
	if err := ValidateName(name); err != nil {
		return nil, err
	}
	sec, err := call(ctx, s, func() (string, error) { return s.B.Get(Service, name) })
	if errors.Is(err, keyring.ErrNotFound) {
		return nil, notFound(name)
	}
	if err != nil {
		return nil, s.wrap(err)
	}
	return decode(name, sec)
}

// Set stores a profile, replacing an existing one, and reads it back: a
// failed write must not look like a success (macOS `security -i` may not
// report one).
func (s *Store) Set(ctx context.Context, name string, env map[string]string) error {
	if err := ValidateName(name); err != nil {
		return err
	}
	if err := ValidateEnv(env); err != nil {
		return err
	}
	sec, err := encode(env)
	if err != nil {
		return err
	}
	_, err = call(ctx, s, func() (struct{}, error) { return struct{}{}, s.B.Set(Service, name, sec) })
	if errors.Is(err, keyring.ErrSetDataTooBig) {
		return fmt.Errorf("the profile is too large for the keychain (%d bytes encoded)", len(sec))
	}
	if err != nil {
		return s.wrap(err)
	}
	got, err := s.Get(ctx, name)
	if err != nil {
		return fmt.Errorf("verifying the stored profile: %w", err)
	}
	if !maps.Equal(got, env) {
		return fmt.Errorf("verifying the stored profile: the keychain returned different values for %s", name)
	}
	return nil
}

// Remove deletes a profile.
func (s *Store) Remove(ctx context.Context, name string) error {
	if err := ValidateName(name); err != nil {
		return err
	}
	_, err := call(ctx, s, func() (struct{}, error) { return struct{}{}, s.B.Delete(Service, name) })
	if errors.Is(err, keyring.ErrNotFound) {
		return notFound(name)
	}
	return s.wrap(err)
}

// Exists reports whether a profile exists and returns its variable names.
func (s *Store) Exists(ctx context.Context, name string) (bool, []string, error) {
	env, err := s.Get(ctx, name)
	if errors.Is(err, ErrNotFound) {
		return false, nil, nil
	}
	if err != nil {
		return false, nil, err
	}
	return true, Keys(env), nil
}

// List returns every profile with its variable names, sorted by name. Items
// under the service with a name that is not a profile name are skipped; items
// whose record is invalid are listed as Invalid.
func (s *Store) List(ctx context.Context) ([]Entry, error) {
	users, err := call(ctx, s, func() ([]string, error) { return s.B.ListUsers(Service) })
	if errors.Is(err, keyring.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, s.wrap(err)
	}
	slices.Sort(users)
	users = slices.Compact(users)
	var out []Entry
	for _, u := range users {
		if ValidateName(u) != nil {
			continue
		}
		env, err := s.Get(ctx, u)
		switch {
		case errors.Is(err, ErrNotFound):
			continue
		case errors.Is(err, ErrInvalid):
			out = append(out, Entry{Name: u, Invalid: true})
		case err != nil:
			return nil, err
		default:
			out = append(out, Entry{Name: u, Keys: Keys(env)})
		}
	}
	return out, nil
}
