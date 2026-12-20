//go:build darwin

package secrets

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

func TestKeychainStoreReal(t *testing.T) {
	if _, err := os.Stat(SecurityPath); err != nil {
		t.Skip(SecurityPath + " is not available")
	}
	service := fmt.Sprintf("agent-sandbox-test-%d", time.Now().UnixNano())
	store := NewKeychainStore(ExecRunner{}, service)
	const key = "ASB_REAL_TEST_KEY"
	const value = "dummy-keychain-value-never-print"
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	t.Cleanup(func() {
		c, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = store.Remove(c, key)
	})

	if err := store.Set(ctx, key, value); err != nil {
		t.Fatal(err)
	}
	got, err := store.Get(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	if got != value {
		t.Fatalf("Get = %q", got)
	}
	keys, err := store.Keys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(keys, ","), key) {
		t.Errorf("Keys = %q", keys)
	}
	// An empty value (a migrated `KEY=` line) is stored and read back as
	// empty: `security` is given an empty value twice.
	if err := store.Set(ctx, key, ""); err != nil {
		t.Fatalf("Set(empty) = %v", err)
	}
	if got, err := store.Get(ctx, key); err != nil || got != "" {
		t.Fatalf("Get(empty) = %q, %v", got, err)
	}
	if err := store.Remove(ctx, key); err != nil {
		t.Fatal(err)
	}
	keys, err = store.Keys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(keys, ","), key) {
		t.Errorf("removed key still listed: %q", keys)
	}
}
