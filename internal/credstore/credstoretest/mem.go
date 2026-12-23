// Package credstoretest provides an in-memory credstore.Backend with
// go-keyring's error semantics.
package credstoretest

import (
	"maps"
	"slices"
	"sync"

	"github.com/zalando/go-keyring"
)

// Mem is an in-memory keychain.
type Mem struct {
	mu    sync.Mutex
	items map[string]map[string]string

	// Mangle, if set, rewrites a secret as it is stored, to simulate a write
	// the keychain silently altered.
	Mangle func(string) string
	// Block, if set, makes every call wait until it is closed.
	Block chan struct{}
	// SetErr, if set, is returned by Set.
	SetErr error
}

func (m *Mem) wait() {
	if m.Block != nil {
		<-m.Block
	}
}

// Set implements credstore.Backend.
func (m *Mem) Set(service, user, secret string) error {
	m.wait()
	if m.SetErr != nil {
		return m.SetErr
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.items == nil {
		m.items = map[string]map[string]string{}
	}
	if m.items[service] == nil {
		m.items[service] = map[string]string{}
	}
	if m.Mangle != nil {
		secret = m.Mangle(secret)
	}
	m.items[service][user] = secret
	return nil
}

// Get implements credstore.Backend.
func (m *Mem) Get(service, user string) (string, error) {
	m.wait()
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.items[service][user]
	if !ok {
		return "", keyring.ErrNotFound
	}
	return v, nil
}

// Delete implements credstore.Backend.
func (m *Mem) Delete(service, user string) error {
	m.wait()
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.items[service][user]; !ok {
		return keyring.ErrNotFound
	}
	delete(m.items[service], user)
	return nil
}

// ListUsers implements credstore.Backend.
func (m *Mem) ListUsers(service string) ([]string, error) {
	m.wait()
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Sorted(maps.Keys(m.items[service])), nil
}
