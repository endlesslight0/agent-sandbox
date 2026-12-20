package setup

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"k8c.io/agent-sandbox/internal/config"
	"k8c.io/agent-sandbox/internal/secrets"
	"k8c.io/agent-sandbox/internal/shellquote"
)

func storeLabel(o Options) string {
	if o.StoreKind == config.SecretsStoreKeychain {
		return "the macOS Keychain (service " + o.KeychainService + ")"
	}
	return o.Paths.SecretsFile()
}

func storeModeNote(o Options) string {
	if o.StoreKind == config.SecretsStoreKeychain {
		return ""
	}
	return " (mode 0600)"
}

// keychainDeleteCommand is the shell-quoted command that deletes one
// Keychain item: key names may contain spaces (config.CheckEnvName).
func keychainDeleteCommand(service, name string) string {
	return "security delete-generic-password -s " + shellquote.Quote(service) + " -a " + shellquote.Quote(name)
}

func keyUndo(o Options, name string) string {
	if o.StoreKind == config.SecretsStoreKeychain {
		return "run `" + keychainDeleteCommand(o.KeychainService, name) + "`"
	}
	return "remove that line, or re-run setup and choose remove"
}

// StoreStep is setup step 4 (spec 13.2): choose the macOS Keychain or
// secrets.env, write secrets_store, and migrate existing keys. It returns
// the store the following steps must use.
func StoreStep(ctx context.Context, o Options) (secrets.Store, string, error) {
	o = withDefaultStore(o)
	choice, err := o.Prompter.Choose(
		"Store agent keys in the macOS Keychain (recommended) or in ~/.config/agent-sandbox/secrets.env?",
		[]string{"macOS Keychain (recommended)", "secrets.env file"})
	if err != nil {
		return nil, "", err
	}
	file := secrets.FileStore{Path: o.Paths.SecretsFile()}

	if choice == 1 {
		if o.StoreKind == config.SecretsStoreKeychain {
			// Ask for the switch first, but write the config only after
			// the copy into the file store: a declined switch copies
			// nothing (spec 13.2 ties the migration to the choice), and a
			// failed copy never leaves the config pointing at an empty
			// store.
			applied, writeConfig, err := planGlobalConfig(o.Paths, []ConfigEdit{{Key: "secrets_store", Value: `"file"`}}, o.Prompter)
			if err != nil {
				return nil, "", err
			}
			if !hasKey(applied, "secrets_store") {
				o.Prompter.Printf("  kept the macOS Keychain")
				return o.Store, o.StoreKind, nil
			}
			keys, err := copyKeys(ctx, o.Store, file)
			if err != nil {
				return nil, "", err
			}
			if err := writeConfig(); err != nil {
				return nil, "", err
			}
			for _, key := range keys {
				if err := o.Store.Remove(ctx, key); err != nil {
					return nil, "", err
				}
			}
		} else if err := migrateStrandedKeychain(ctx, o, file); err != nil {
			return nil, "", err
		}
		o.Summary.Add("Secrets backend: file ("+o.Paths.SecretsFile()+")",
			"edit secrets.env, or run setup and choose the Keychain")
		return file, config.SecretsStoreFile, nil
	}

	keychain, err := o.Keychain(o.KeychainPrompt)
	if err != nil {
		return nil, "", err
	}
	var keys []string
	if o.StoreKind == config.SecretsStoreKeychain {
		// Not a switch: nothing migrates without asking, and a live
		// Keychain item is never overwritten from a leftover secrets.env.
		if keys, err = migrateStrandedFile(ctx, o, file, keychain); err != nil {
			return nil, "", err
		}
	} else {
		// Same order as above: ask, copy into the Keychain, switch the
		// config, then drop the file's keys.
		applied, writeConfig, err := planGlobalConfig(o.Paths, []ConfigEdit{{Key: "secrets_store", Value: `"keychain"`}}, o.Prompter)
		if err != nil {
			return nil, "", err
		}
		if !hasKey(applied, "secrets_store") {
			o.Prompter.Printf("  kept the secrets.env file")
			return o.Store, o.StoreKind, nil
		}
		if keys, err = copyKeys(ctx, file, keychain); err != nil {
			return nil, "", err
		}
		if err := writeConfig(); err != nil {
			return nil, "", err
		}
		for _, key := range keys {
			if err := file.Remove(ctx, key); err != nil {
				return nil, "", err
			}
		}
		if err := file.DeleteIfEmpty(); err != nil {
			return nil, "", err
		}
	}
	if o.KeychainPrompt {
		if err := reapplyKeychainPrompt(ctx, o, keychain, keys); err != nil {
			return nil, "", err
		}
	}
	o.Summary.Add("Secrets backend: macOS Keychain (service "+o.KeychainService+")",
		"run `security delete-generic-password -s "+shellquote.Quote(o.KeychainService)+" -a <NAME>` for each key, or choose the file store")
	return keychain, config.SecretsStoreKeychain, nil
}

// copyKeys copies every key of from into to and returns the keys.
func copyKeys(ctx context.Context, from, to secrets.Store) ([]string, error) {
	keys, err := from.Keys(ctx)
	if err != nil {
		return nil, err
	}
	for _, key := range keys {
		value, err := from.Get(ctx, key)
		if err != nil {
			return nil, err
		}
		if err := to.Set(ctx, key, value); err != nil {
			return nil, err
		}
	}
	return keys, nil
}

// reapplyKeychainPrompt offers to re-add the Keychain items this step did not
// just write (written lists those), so keychain_prompt applies to them too:
// an item's ACL is set when it is written, and an item added before
// keychain_prompt was set keeps reading silently (spec 13.2, 13.3). Set
// reads the value, deletes the item and adds it back with the asking ACL,
// restoring the old item if that fails. Values are never printed.
func reapplyKeychainPrompt(ctx context.Context, o Options, kc secrets.Store, written []string) error {
	keys, err := kc.Keys(ctx)
	if err != nil {
		return err
	}
	var older []string
	for _, key := range keys {
		if !slices.Contains(written, key) {
			older = append(older, key)
		}
	}
	if len(older) == 0 {
		return nil
	}
	ok, err := o.Prompter.Confirm(fmt.Sprintf("keychain_prompt is set, but Keychain items added before it was set (%s) read without asking. Re-add them so every read asks?",
		strings.Join(older, ", ")), true)
	if err != nil || !ok {
		return err
	}
	for _, key := range older {
		value, err := kc.Get(ctx, key)
		if err != nil {
			return err
		}
		if err := kc.Set(ctx, key, value); err != nil {
			return err
		}
		o.Prompter.Printf("  re-added %s; reading it now asks", key)
	}
	return nil
}

// migrateStrandedFile runs when the Keychain is chosen and the config
// already selects it: keys left in secrets.env (the state doctor warns
// about) are offered for a move into the Keychain, set first and removed from
// the file only after the Keychain write; the file is deleted when no keys
// remain. A key already in the Keychain keeps the Keychain's value; its file
// line is named and left alone. It returns the keys it wrote. Values are
// never printed.
func migrateStrandedFile(ctx context.Context, o Options, file secrets.FileStore, kc secrets.Store) ([]string, error) {
	keys, err := file.Keys(ctx)
	if err != nil || len(keys) == 0 {
		return nil, err
	}
	kcKeys, err := kc.Keys(ctx)
	if err != nil {
		return nil, err
	}
	var move, both []string
	for _, key := range keys {
		if slices.Contains(kcKeys, key) {
			both = append(both, key)
		} else {
			move = append(move, key)
		}
	}
	o.Prompter.Printf("  %s still has: %s", o.Paths.SecretsFile(), strings.Join(keys, ", "))
	for _, key := range both {
		o.Prompter.Printf("  %s is also in the macOS Keychain; keeping the Keychain's value. Remove its line from %s",
			key, o.Paths.SecretsFile())
	}
	if len(move) == 0 {
		return nil, nil
	}
	ok, err := o.Prompter.Confirm(fmt.Sprintf("Move %s from secrets.env to the macOS Keychain?", strings.Join(move, ", ")), true)
	if err != nil || !ok {
		return nil, err
	}
	var moved []string
	for _, key := range move {
		value, err := file.Get(ctx, key)
		if err != nil {
			return moved, err
		}
		if err := kc.Set(ctx, key, value); err != nil {
			return moved, err
		}
		if err := file.Remove(ctx, key); err != nil {
			return moved, err
		}
		moved = append(moved, key)
		o.Prompter.Printf("  moved %s to %s", key, storeLabel(o))
		o.Summary.Add("Moved "+key+" from "+o.Paths.SecretsFile()+" to the macOS Keychain", keyUndo(o, key))
	}
	return moved, file.DeleteIfEmpty()
}

// migrateStrandedKeychain runs when the file store is chosen and the config
// already selects it: Keychain items left in the service (the state doctor
// warns about) are offered for a move into secrets.env, copied first and
// removed from the Keychain only after the file write. A key already in the
// file keeps the file's value; its Keychain item is named with the delete
// command and left alone. Values are never printed.
func migrateStrandedKeychain(ctx context.Context, o Options, file secrets.FileStore) error {
	if o.Keychain == nil {
		return nil
	}
	kc, err := o.Keychain(o.KeychainPrompt)
	if err != nil {
		// Optional migration: a locked or unavailable Keychain must not fail
		// choosing the file store.
		o.Prompter.Printf("  ! could not open the macOS Keychain: %v", err)
		return nil
	}
	keys, err := kc.Keys(ctx)
	if err != nil {
		o.Prompter.Printf("  ! could not list Keychain items (service %s): %v", o.KeychainService, err)
		return nil
	}
	if len(keys) == 0 {
		return nil
	}
	fileKeys, err := file.Keys(ctx)
	if err != nil {
		return err
	}
	var move, both []string
	for _, key := range keys {
		if slices.Contains(fileKeys, key) {
			both = append(both, key)
		} else {
			move = append(move, key)
		}
	}
	o.Prompter.Printf("  the macOS Keychain (service %s) still has: %s", o.KeychainService, strings.Join(keys, ", "))
	for _, key := range both {
		o.Prompter.Printf("  %s is also in secrets.env; keeping the file's value. Remove the Keychain copy with `%s`",
			key, keychainDeleteCommand(o.KeychainService, key))
	}
	if len(move) == 0 {
		return nil
	}
	ok, err := o.Prompter.Confirm(fmt.Sprintf("Move %s from the Keychain to secrets.env?", strings.Join(move, ", ")), true)
	if err != nil || !ok {
		return err
	}
	for _, key := range move {
		value, err := kc.Get(ctx, key)
		if err != nil {
			return err
		}
		if err := file.Set(ctx, key, value); err != nil {
			return err
		}
		if err := kc.Remove(ctx, key); err != nil {
			return err
		}
		o.Prompter.Printf("  moved %s to %s (mode 0600)", key, o.Paths.SecretsFile())
		o.Summary.Add("Moved "+key+" from the Keychain to "+o.Paths.SecretsFile(), keyUndo(o, key))
	}
	return nil
}
