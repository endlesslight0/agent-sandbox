package secrets

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"k8c.io/agent-sandbox/internal/config"
	"k8c.io/agent-sandbox/internal/fspath"
	"k8c.io/agent-sandbox/internal/paths"
)

// Store is the credential backend. Every read and write of agent keys goes
// through one, so the file and Keychain implementations stay isolated.
type Store interface {
	Name() string
	Keys(ctx context.Context) ([]string, error)
	Get(ctx context.Context, name string) (string, error)
	Set(ctx context.Context, name, value string) error
	Remove(ctx context.Context, name string) error
}

// FileStore is the secrets.env backend.
type FileStore struct{ Path string }

func (s FileStore) Name() string { return config.SecretsStoreFile }

func (s FileStore) Keys(context.Context) ([]string, error) { return Keys(s.Path) }

func (s FileStore) Get(_ context.Context, name string) (string, error) {
	return Get(s.Path, name)
}

func (s FileStore) Set(_ context.Context, name, value string) error {
	return Set(s.Path, name, value)
}

func (s FileStore) Remove(_ context.Context, name string) error {
	return Remove(s.Path, name)
}

// Validate applies the file-mode and regular-file rules.
func (s FileStore) Validate() error {
	_, err := config.CheckSecrets(s.Path)
	return err
}

// DeleteIfEmpty removes the file when it has no keys left. A missing file is
// not an error.
func (s FileStore) DeleteIfEmpty() error {
	keys, err := Keys(s.Path)
	if err != nil {
		return err
	}
	if len(keys) > 0 {
		return nil
	}
	if err := os.Remove(s.Path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// KeyError names a key that could not be read. It never carries a value.
type KeyError struct {
	Name string
	Err  error
}

func (e *KeyError) Error() string {
	return fmt.Sprintf("cannot read %s: %v", e.Name, e.Err)
}

func (e *KeyError) Unwrap() error { return e.Err }

// WriteEnvFile writes key=value lines from store to dst atomically, mode
// 0600. With names it writes only those keys; without, every key in the
// store. A missing, empty or multiline value fails closed with its name.
func WriteEnvFile(ctx context.Context, store Store, dst string, names ...string) error {
	keys := names
	if len(keys) == 0 {
		var err error
		keys, err = store.Keys(ctx)
		if err != nil {
			return err
		}
	}
	var b strings.Builder
	for _, name := range keys {
		if err := checkKey(name); err != nil {
			return err
		}
		value, err := store.Get(ctx, name)
		if err != nil {
			return &KeyError{Name: name, Err: err}
		}
		if value == "" {
			return &KeyError{Name: name, Err: errors.New("value is empty")}
		}
		if strings.ContainsAny(value, "\r\n") {
			return &KeyError{Name: name, Err: errors.New("value contains a newline")}
		}
		b.WriteString(name)
		b.WriteByte('=')
		b.WriteString(value)
		b.WriteByte('\n')
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	return writeAtomic(dst, []byte(b.String()))
}

// ServiceFor returns the Keychain service for these paths. The default
// ~/.config/agent-sandbox uses "agent-sandbox"; any other config dir gets
// "agent-sandbox.<first 12 hex of sha256(absolute ConfigDir)>", so test and
// isolated setups can never see or change the real items.
func ServiceFor(p paths.Paths) string {
	// Canonicalize both spellings: run passes canonicalized paths while
	// setup and doctor pass raw ones, and a symlinked $HOME or ~/.config must
	// still select the same Keychain service for all of them.
	dir := fspath.Canonical(fspath.Real(p.ConfigDir))
	if dir == fspath.Canonical(fspath.Real(filepath.Join(p.Home, ".config", "agent-sandbox"))) {
		return defaultKeychainService
	}
	sum := sha256.Sum256([]byte(dir))
	return defaultKeychainService + "." + hex.EncodeToString(sum[:])[:12]
}

// Open returns the configured store: kind is a config secrets_store value,
// "" selecting the file store (config.SecretsStoreKind). service comes from
// ServiceFor; an empty service means the default.
func Open(kind, path, service string, r Runner, prompt bool) (Store, error) {
	switch config.SecretsStoreKind(kind) {
	case config.SecretsStoreFile:
		return FileStore{Path: path}, nil
	case config.SecretsStoreKeychain:
		if runtime.GOOS != "darwin" {
			return nil, errors.New("the keychain secrets store is macOS only")
		}
		if service == "" {
			service = defaultKeychainService
		}
		return NewKeychainStore(r, service, prompt), nil
	default:
		return nil, fmt.Errorf("unknown secrets store %q", kind)
	}
}
