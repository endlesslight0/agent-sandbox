package secrets

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

// itemKeychain is a stateful fake of `security`'s generic passwords. Like
// the real tool, add -U over an existing item updates the value but keeps
// the item's ACL; only a new item gets the ACL -T asks for.
type itemKeychain struct {
	items   map[string]keychainItem
	failAdd string // adding this value fails without storing anything
	corrupt string // adding the value "new-key" stores this instead
	calls   []string
}

type keychainItem struct {
	value    string
	askEvery bool // created with -T "": every read asks
}

var errNotFound = &CommandError{Err: errors.New("exit status 44"), Stderr: "security: The specified item could not be found in the keychain."}

func (k *itemKeychain) Output(_ context.Context, _ string, args ...string) ([]byte, error) {
	k.calls = append(k.calls, args[0])
	acct := args[slices.Index(args, "-a")+1]
	it, ok := k.items[acct]
	switch args[0] {
	case "find-generic-password":
		if !ok {
			return nil, errNotFound
		}
		return []byte(it.value + "\n"), nil
	case "delete-generic-password":
		if !ok {
			return nil, errNotFound
		}
		delete(k.items, acct)
		return nil, nil
	}
	return nil, errors.New("unexpected " + args[0])
}

func (k *itemKeychain) Input(_ context.Context, stdin []byte, _ string, args ...string) ([]byte, error) {
	k.calls = append(k.calls, args[0])
	acct := args[slices.Index(args, "-a")+1]
	value, _, _ := strings.Cut(string(stdin), "\n")
	if k.failAdd != "" && value == k.failAdd {
		return nil, errors.New("exit status 1: user interaction is not allowed")
	}
	if k.corrupt != "" && value == "new-key" {
		value = k.corrupt
	}
	if it, ok := k.items[acct]; ok && slices.Contains(args, "-U") {
		it.value = value
		k.items[acct] = it
		return nil, nil
	}
	i := slices.Index(args, "-T")
	k.items[acct] = keychainItem{value: value, askEvery: i >= 0 && args[i+1] == ""}
	return nil, nil
}

// A replace that fails (the add is refused, or the read-back differs) puts
// the previous value back: setup's "replace" never loses a working key.
func TestKeychainSetFailedReplaceRestoresTheOldValue(t *testing.T) {
	for _, prompt := range []bool{false, true} {
		for name, broken := range map[string]func(*itemKeychain){
			"add fails":         func(k *itemKeychain) { k.failAdd = "new-key" },
			"read-back differs": func(k *itemKeychain) { k.corrupt = "garbage" },
		} {
			k := &itemKeychain{items: map[string]keychainItem{"A": {value: "old-working-key", askEvery: prompt}}}
			broken(k)
			s := NewKeychainStore(k, defaultKeychainService, prompt)
			err := s.Set(context.Background(), "A", "new-key")
			if err == nil {
				t.Errorf("prompt=%v, %s: Set succeeded", prompt, name)
				continue
			}
			if strings.Contains(err.Error(), "old-working-key") || strings.Contains(err.Error(), "new-key") {
				t.Errorf("prompt=%v, %s: error contains a value: %v", prompt, name, err)
			}
			if it, ok := k.items["A"]; !ok || it.value != "old-working-key" {
				t.Errorf("prompt=%v, %s: item after a failed replace = %+v, %v; want the old value back (calls %q)", prompt, name, it, ok, k.calls)
			}
		}
	}
}

// keychain_prompt switches the ACL both ways: an item created with -T ""
// stops asking once the setting is off and the key is set again, and the
// other way round.
func TestKeychainSetAppliesThePromptSettingToAnExistingItem(t *testing.T) {
	for _, prompt := range []bool{false, true} {
		k := &itemKeychain{items: map[string]keychainItem{"A": {value: "old", askEvery: !prompt}}}
		if err := NewKeychainStore(k, defaultKeychainService, prompt).Set(context.Background(), "A", "new"); err != nil {
			t.Fatal(err)
		}
		if it := k.items["A"]; it.value != "new" || it.askEvery != prompt {
			t.Errorf("prompt=%v: item = %+v, want value new and askEvery %v", prompt, it, prompt)
		}
	}
}

// A first Set (no item yet) adds and verifies; a failure leaves nothing.
func TestKeychainSetNewItem(t *testing.T) {
	k := &itemKeychain{items: map[string]keychainItem{}}
	if err := NewKeychainStore(k, defaultKeychainService).Set(context.Background(), "A", "v"); err != nil || k.items["A"].value != "v" {
		t.Fatalf("Set = %v, items %+v", err, k.items)
	}
	k = &itemKeychain{items: map[string]keychainItem{}, corrupt: "x"}
	if err := NewKeychainStore(k, defaultKeychainService).Set(context.Background(), "A", "new-key"); err == nil {
		t.Fatal("corrupt store accepted")
	}
	if _, ok := k.items["A"]; ok {
		t.Errorf("a corrupt new item stayed: %+v", k.items)
	}
}

// An empty value is a value (spec 13.3: an empty item is an empty value), so
// migrating `KEY=` from secrets.env into the Keychain stores an empty item
// instead of aborting; a value with a newline is still refused.
func TestKeychainSetEmptyValue(t *testing.T) {
	k := &itemKeychain{items: map[string]keychainItem{"A": {value: "old"}}}
	if err := NewKeychainStore(k, defaultKeychainService).Set(context.Background(), "A", ""); err != nil {
		t.Fatalf("Set(empty) = %v", err)
	}
	if it, ok := k.items["A"]; !ok || it.value != "" {
		t.Errorf("item = %+v, %v; want an empty item", it, ok)
	}
	for _, bad := range []string{"a\nb", "a\r"} {
		if err := NewKeychainStore(k, defaultKeychainService).Set(context.Background(), "A", bad); err == nil {
			t.Errorf("Set(%q) succeeded", bad)
		}
	}
}

// Get trims exactly one trailing newline (spec 13.3); a carriage return is
// part of the value.
func TestKeychainGetKeepsCarriageReturn(t *testing.T) {
	k := &itemKeychain{items: map[string]keychainItem{"A": {value: "v\r"}}}
	if got, err := NewKeychainStore(k, defaultKeychainService).Get(context.Background(), "A"); err != nil || got != "v\r" {
		t.Errorf("Get = %q, %v; want %q", got, err, "v\r")
	}
}
