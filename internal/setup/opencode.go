package setup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const (
	openCodeKey     = "OPENCODE_API_KEY"
	sqlite3Path     = "/usr/bin/sqlite3"
	openCodeConsole = "https://opencode.ai/console/account#api-keys"
)

// openCodeMeta is metadata about an importable key; it never contains the key.
type openCodeMeta struct {
	Source   string // "OpenCode v2" or "OpenCode v1"
	Updated  int64  // unix milliseconds (v2), 0 for v1
	Type     string
	KeyLen   int
	DBPath   string
	AuthPath string
}

// chooseSource prefers v2 and notes a v1 leftover. It is pure.
func chooseSource(v2, v1 *openCodeMeta) (*openCodeMeta, string) {
	if v2 != nil {
		note := ""
		if v1 != nil {
			note = "ignored an older key in auth.json (an OpenCode v1 leftover)"
		}
		return v2, note
	}
	return v1, ""
}

// OpenCodeStep is setup step 6 (spec 13.2): the OpenCode Go key: a version-aware import offer
// (default No), then a hidden paste. It never reads the key before the user
// says yes and never echoes it.
func OpenCodeStep(ctx context.Context, o Options) (imported bool, err error) {
	o = withDefaultStore(o)
	if o.Output == nil {
		o.Output = ExecOutput{}
	}
	if o.LookPath == nil {
		o.LookPath = defaultLookPath
	}
	keys, err := o.Store.Keys(ctx)
	if err != nil {
		return false, err
	}
	if hasKey(keys, openCodeKey) {
		o.Prompter.Printf("%s: set", openCodeKey)
		choice, err := o.Prompter.Choose("Keep, replace or remove it?", []string{"Keep", "Replace", "Remove"})
		if err != nil {
			return false, err
		}
		switch choice {
		case 0:
			if err := SeedOpenCode(o.Paths.HomeSeedDir(), o.Permissive); err != nil {
				return false, err
			}
			o.Summary.Add("OpenCode home seed: "+o.Paths.HomeSeedDir(),
				"delete "+o.Paths.HomeSeedDir()+"; existing sandboxes keep their homes")
			return false, nil
		case 2:
			if err := o.Store.Remove(ctx, openCodeKey); err != nil {
				return false, err
			}
			o.Prompter.Printf("removed %s", openCodeKey)
			return false, nil
		}
	} else {
		ok, err := o.Prompter.Confirm("Set up OpenCode Go?", true)
		if err != nil {
			return false, err
		}
		if !ok {
			return false, nil
		}
	}

	o.Prompter.Printf("OpenCode Go")
	meta, note, mErr := openCodeMetaFor(ctx, o)
	if mErr != nil {
		o.Prompter.Printf("  Couldn't read a key from your OpenCode login (%v)", mErr)
	} else if meta != nil {
		when := ""
		if meta.Updated > 0 {
			when = ", saved " + time.UnixMilli(meta.Updated).UTC().Format("2006-01-02")
		}
		o.Prompter.Printf("  Found an OpenCode Go key in your OpenCode login (%s%s).", meta.Source, when)
		if note != "" {
			o.Prompter.Printf("  Note: %s.", note)
		}
		o.Prompter.Printf("  Import this key into agent-sandbox?")
		o.Prompter.Printf("    y: copy it to %s, where the agent in every sandbox can read it", storeLabel(o))
		o.Prompter.Printf("    n: do not copy it; paste a separate key instead")
		o.Prompter.Printf("  A dedicated key from %s is safer and can be revoked on its own.", openCodeConsole)
		yes, err := o.Prompter.Confirm("Import this key?", false)
		if err != nil {
			return false, err
		}
		if yes {
			key, err := readOpenCodeKey(ctx, o, meta)
			if err != nil {
				o.Prompter.Printf("  Couldn't read the key from your OpenCode login (%v)", err)
			} else if err := saveOpenCodeKey(ctx, o, key); err != nil {
				// Any failure falls back to the paste (spec 13.3); the
				// errors name keys only, never the value.
				o.Prompter.Printf("  Couldn't save the imported key (%v)", err)
			} else {
				return true, nil
			}
		}
	}
	if meta == nil && mErr == nil {
		o.Prompter.Printf("  No OpenCode Go key was found in your OpenCode login.")
	}
	o.Prompter.Printf("  Create a key just for agent-sandbox in the OpenCode console (%s),", openCodeConsole)
	o.Prompter.Printf("  e.g. named \"agent-sandbox\". A separate key can be revoked without logging out your own")
	o.Prompter.Printf("  OpenCode, and the agent inside the sandbox can read it.")
	key, err := o.Prompter.Secret("  Paste the key (hidden): ")
	if err != nil {
		return false, err
	}
	return false, saveOpenCodeKey(ctx, o, key)
}

// saveOpenCodeKey validates a key without echoing it, writes it and seeds the
// home. It is shared by the setup step and re-verification.
func saveOpenCodeKey(ctx context.Context, o Options, key string) error {
	key = strings.TrimSpace(key)
	if key == "" {
		return errors.New("no OpenCode key entered")
	}
	if strings.ContainsAny(key, " \t\r\n") {
		return errors.New("OpenCode key contains whitespace")
	}
	if len(key) < 20 {
		return errors.New("OpenCode key looks too short")
	}
	if err := o.Store.Set(ctx, openCodeKey, key); err != nil {
		return err
	}
	o.Prompter.Printf("  ✓ saved %s to %s%s", openCodeKey, storeLabel(o), storeModeNote(o))
	o.Summary.Add("OpenCode key: "+storeLabel(o)+" ("+openCodeKey+")", keyUndo(o, openCodeKey))
	if err := SeedOpenCode(o.Paths.HomeSeedDir(), o.Permissive); err != nil {
		return fmt.Errorf("seeding OpenCode settings: %w", err)
	}
	o.Summary.Add("OpenCode home seed: "+o.Paths.HomeSeedDir(),
		"delete "+o.Paths.HomeSeedDir()+"; existing sandboxes keep their homes")
	return nil
}

// openCodeMetaFor locates the store, reads metadata only and chooses the
// source. It reads no key.
func openCodeMetaFor(ctx context.Context, o Options) (*openCodeMeta, string, error) {
	paths, err := openCodePaths(ctx, o)
	if err != nil {
		return nil, "", err
	}
	v2, v2err := v2Meta(ctx, o, paths.db)
	if v2err != nil {
		return nil, "", v2err
	}
	v1, v1err := v1Meta(paths.auth)
	if v1err != nil {
		if v2 == nil {
			return nil, "", v1err
		}
		v1 = nil // a stale/broken v1 file must not hide a valid v2 key
	}
	src, note := chooseSource(v2, v1)
	return src, note, nil
}

type openCodeStorePaths struct{ data, db, auth string }

func openCodePaths(ctx context.Context, o Options) (openCodeStorePaths, error) {
	data := filepath.Join(o.Paths.Home, ".local", "share", "opencode")
	db := ""
	if o.LookPath != nil {
		if bin, err := o.LookPath("opencode"); err == nil {
			c, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			if out, err := o.Output.Output(c, bin, "debug", "paths"); err == nil {
				parsed := parseOpenCodePaths(out)
				if parsed.data != "" {
					data = parsed.data
				}
				db = parsed.db
			}
		}
	}
	if db == "" {
		db = filepath.Join(data, "opencode.db")
	}
	paths := openCodeStorePaths{data: data, db: db, auth: filepath.Join(data, "auth.json")}
	// opencode ran in /, but a relative answer would be resolved here, in
	// the process cwd (normally the agent-writable project).
	for _, p := range []string{paths.data, paths.db} {
		if !filepath.IsAbs(p) {
			return openCodeStorePaths{}, fmt.Errorf("opencode reported %q, which is not an absolute path", p)
		}
	}
	for _, dir := range []string{paths.data, filepath.Dir(paths.db)} {
		if err := checkOpenCodeDir(dir); err != nil {
			return openCodeStorePaths{}, err
		}
	}
	for _, p := range []string{paths.data, paths.db, paths.auth} {
		if strings.ContainsAny(p, "?#") {
			return openCodeStorePaths{}, fmt.Errorf("path %q contains '?' or '#'", p)
		}
	}
	return paths, nil
}

func parseOpenCodePaths(out []byte) openCodeStorePaths {
	var p openCodeStorePaths
	for _, line := range strings.Split(string(out), "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), " ")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		switch key {
		case "data":
			p.data = value
		case "db":
			p.db = value
		}
	}
	return p
}

const metaQuery = `select time_updated as updated, json_extract(value,'$.type') as type, length(json_extract(value,'$.key')) as key_len from credential where integration_id = 'opencode-go' and active = 1 order by time_updated desc limit 1;`
const keyQuery = `select json_extract(value,'$.key') as key from credential where integration_id = 'opencode-go' and active = 1 order by time_updated desc limit 1;`

func v2Meta(ctx context.Context, o Options, db string) (*openCodeMeta, error) {
	fi, err := os.Lstat(db)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if err := checkOpenCodeFile(fi, db); err != nil {
		return nil, err
	}
	if _, err := os.Stat(sqlite3Path); err != nil {
		return nil, fmt.Errorf("%s is not available", sqlite3Path)
	}
	c, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := o.Output.Output(c, sqlite3Path, "-readonly", "-json", "file:"+db+"?mode=ro", metaQuery)
	if err != nil {
		return nil, err
	}
	var rows []struct {
		Updated int64  `json:"updated"`
		Type    string `json:"type"`
		KeyLen  int    `json:"key_len"`
	}
	if err := json.Unmarshal(out, &rows); err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, nil
	}
	if rows[0].Type != "key" || rows[0].KeyLen <= 0 {
		return nil, errors.New("unknown OpenCode v2 credential format")
	}
	return &openCodeMeta{Source: "OpenCode v2", Updated: rows[0].Updated, Type: rows[0].Type, KeyLen: rows[0].KeyLen, DBPath: db}, nil
}

type authFile map[string]struct {
	Type string `json:"type"`
	Key  string `json:"key"`
}

func v1Meta(path string) (*openCodeMeta, error) {
	fi, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if err := checkOpenCodeFile(fi, path); err != nil {
		return nil, err
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var a authFile
	if err := json.Unmarshal(b, &a); err != nil {
		return nil, err
	}
	e, ok := a["opencode-go"]
	if !ok {
		return nil, nil
	}
	if e.Type != "api" || e.Key == "" {
		return nil, errors.New("unknown OpenCode v1 credential format")
	}
	return &openCodeMeta{Source: "OpenCode v1", Type: e.Type, KeyLen: len(e.Key), AuthPath: path}, nil
}

func readOpenCodeKey(ctx context.Context, o Options, m *openCodeMeta) (string, error) {
	if m.DBPath != "" {
		c, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		out, err := o.Output.Output(c, sqlite3Path, "-readonly", "-json", "file:"+m.DBPath+"?mode=ro", keyQuery)
		if err != nil {
			return "", err
		}
		var rows []struct {
			Key string `json:"key"`
		}
		if err := json.Unmarshal(out, &rows); err != nil {
			return "", err
		}
		if len(rows) == 0 || rows[0].Key == "" {
			return "", errors.New("no key in the OpenCode credential")
		}
		return rows[0].Key, nil
	}
	b, err := os.ReadFile(m.AuthPath)
	if err != nil {
		return "", err
	}
	var a authFile
	if err := json.Unmarshal(b, &a); err != nil {
		return "", err
	}
	e, ok := a["opencode-go"]
	if !ok || e.Key == "" {
		return "", errors.New("no key in the OpenCode login")
	}
	return e.Key, nil
}

// checkOpenCodeDir refuses a symlinked (or foreign-owned) store directory,
// so a leaf check cannot be bypassed through a symlinked parent.
func checkOpenCodeDir(dir string) error {
	fi, err := os.Lstat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s is a symlink", dir)
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Getuid() {
		return fmt.Errorf("%s is not owned by you", dir)
	}
	return nil
}

func checkOpenCodeFile(fi os.FileInfo, path string) error {
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s is a symlink", path)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Getuid() {
		return fmt.Errorf("%s is not owned by you", path)
	}
	return nil
}

// SeedOpenCode writes the schema marker and the v2 permissions into the home
// seed: the permissive defaults, or an empty array when declined.
func SeedOpenCode(dir string, permissive bool) error {
	cfg := openCodePermissions(permissive)
	cfg["$schema"] = "https://opencode.ai/config.json"
	return MergeJSONFile(filepath.Join(dir, openCodeConfigFile), cfg)
}

// openCodePermissions is the v2 permissions array: allow-all with explicit
// .env reads, or empty when declined, which replaces an earlier allow-all
// seed, including on a re-run that declines permissive mode.
func openCodePermissions(permissive bool) map[string]any {
	if !permissive {
		return map[string]any{"permissions": []any{}}
	}
	return map[string]any{"permissions": []any{
		map[string]any{"action": "*", "resource": "*", "effect": "allow"},
		map[string]any{"action": "read", "resource": "*.env", "effect": "allow"},
		map[string]any{"action": "read", "resource": "*.env.*", "effect": "allow"},
	}}
}
