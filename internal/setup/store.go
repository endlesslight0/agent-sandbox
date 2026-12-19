package setup

import (
	"context"

	"k8c.io/agent-sandbox/internal/secrets"
)

func storeLabel(o Options) string {
	if o.StoreKind == "keychain" {
		return "the macOS Keychain (service " + o.KeychainService + ")"
	}
	return o.Paths.SecretsFile()
}

func storeModeNote(o Options) string {
	if o.StoreKind == "keychain" {
		return ""
	}
	return " (mode 0600)"
}

func keyUndo(o Options, name string) string {
	if o.StoreKind == "keychain" {
		return "run `security delete-generic-password -s " + o.KeychainService + " -a " + name + "`"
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
		if o.StoreKind == "keychain" {
			// Copy into the file store first and switch the config only
			// after: a failure never leaves the config pointing at an empty
			// store. A declined edit keeps both copies, which is harmless.
			keys, err := o.Store.Keys(ctx)
			if err != nil {
				return nil, "", err
			}
			for _, key := range keys {
				value, err := o.Store.Get(ctx, key)
				if err != nil {
					return nil, "", err
				}
				if err := file.Set(ctx, key, value); err != nil {
					return nil, "", err
				}
			}
			applied, err := EditGlobalConfig(o.Paths, []ConfigEdit{{Key: "secrets_store", Value: `"file"`}}, o.Prompter)
			if err != nil {
				return nil, "", err
			}
			if !hasKey(applied, "secrets_store") {
				o.Prompter.Printf("  kept the macOS Keychain")
				return o.Store, o.StoreKind, nil
			}
			for _, key := range keys {
				if err := o.Store.Remove(ctx, key); err != nil {
					return nil, "", err
				}
			}
		}
		o.Summary.Add("Secrets backend: file ("+o.Paths.SecretsFile()+")",
			"edit secrets.env, or run setup and choose the Keychain")
		return file, "file", nil
	}

	keychain, err := o.Keychain(o.KeychainPrompt)
	if err != nil {
		return nil, "", err
	}
	// Same order as above: copy into the Keychain, switch the config, then
	// drop the file's keys.
	keys, err := file.Keys(ctx)
	if err != nil {
		return nil, "", err
	}
	for _, key := range keys {
		value, err := file.Get(ctx, key)
		if err != nil {
			return nil, "", err
		}
		if err := keychain.Set(ctx, key, value); err != nil {
			return nil, "", err
		}
	}
	if o.StoreKind != "keychain" {
		applied, err := EditGlobalConfig(o.Paths, []ConfigEdit{{Key: "secrets_store", Value: `"keychain"`}}, o.Prompter)
		if err != nil {
			return nil, "", err
		}
		if !hasKey(applied, "secrets_store") {
			o.Prompter.Printf("  kept the secrets.env file")
			return o.Store, o.StoreKind, nil
		}
	}
	for _, key := range keys {
		if err := file.Remove(ctx, key); err != nil {
			return nil, "", err
		}
	}
	if err := file.DeleteIfEmpty(); err != nil {
		return nil, "", err
	}
	o.Summary.Add("Secrets backend: macOS Keychain (service "+o.KeychainService+")",
		"run `security delete-generic-password -s "+o.KeychainService+" -a <NAME>` for each key, or choose the file store")
	return keychain, "keychain", nil
}
