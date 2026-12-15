// Package mounts computes the container mount plan (spec 4.4, 5). It is pure:
// it takes inputs and returns a plan, so the plan can be golden-tested
// without podman. Security-critical.
package mounts

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"k8c.io/agent-sandbox/internal/config"
	"k8c.io/agent-sandbox/internal/fspath"
	"k8c.io/agent-sandbox/internal/volstore"
)

// Mount is one -v argument or Apple host-directory bind.
type Mount struct {
	Src        string // host path, or volume name when Volume
	Dst        string
	Volume     bool // runtime named volume (podman -v)
	HostVolume bool // host directory backing a project volume (Apple bind)
	RO         bool
	Relabel    bool // ":z", a one-time shared SELinux relabel
}

// Arg renders the mount as a podman -v value.
func (m Mount) Arg() string {
	var opts []string
	if m.RO {
		opts = append(opts, "ro")
	}
	if m.Relabel {
		opts = append(opts, "z")
	}
	s := m.Src + ":" + m.Dst
	if len(opts) > 0 {
		s += ":" + strings.Join(opts, ",")
	}
	return s
}

// Volume is a named volume that must exist before podman run, or a host
// directory backing one on Apple container (Dir non-empty).
type Volume struct {
	Name string
	Home bool   // the home volume, which receives the home seed
	Dir  string // host directory on Apple container; "" means named runtime volume
}

// BinaryPath is where the agent-sandbox binary is mounted in the container.
const BinaryPath = "/usr/local/bin/agent-sandbox"

// HashBinarySrc replaces the content-addressed staged binary path in a policy
// hash: a new binary is stale (the binary label), not a configuration change
// (spec 2.4). The podman and Apple lowerings share it so their hashes cannot
// drift.
const HashBinarySrc = "/agent-sandbox-binary/agent-sandbox"

// NormalizeForHash returns a copy of mounts with the binary mount's source
// replaced by HashBinarySrc, for policy hashing.
func NormalizeForHash(ms []Mount) []Mount {
	out := slices.Clone(ms)
	for i := range out {
		if !out[i].Volume && out[i].Dst == BinaryPath {
			out[i].Src = HashBinarySrc
		}
	}
	return out
}

// Input is everything the plan depends on.
type Input struct {
	Root       string    // the mounted tree, a real path: the project root, or the worktree
	Deny       []string  // existing deny-list paths under Root, relative (ResolveDeny)
	Worktree   *GitMount // worktree mode: the main .git and its openings
	ID         string    // project ID
	Home       string    // $HOME, also the home volume mount point
	Binary     string    // staged agent-sandbox binary (selfbin.Stage)
	Config     config.Config
	VolumesDir string // if non-empty, back volumes with host dirs under it (Apple; spec 3.5)
}

// GitMount describes the main repository's .git in worktree mode.
type GitMount struct {
	GitDir         string // <root>/.git, a real path
	AdminDir       string // GitDir/worktrees/<x>
	ConfigWorktree bool   // AdminDir/config.worktree exists
}

// Plan is the computed mount plan.
type Plan struct {
	Mounts  []Mount
	Volumes []Volume
	Env     []string // K=V session env set by cache presets
}

// VolumeName returns asb-<project-id>-<suffix>.
func VolumeName(projectID, suffix string) string {
	return "asb-" + projectID + "-" + suffix
}

// Build returns the mount plan. Order matters for readability only: podman
// sorts mounts by destination, so parents are mounted before nested mounts.
func Build(in Input) (Plan, error) {
	switch {
	case in.Config.Git == "ro" && in.Worktree != nil:
		return Plan{}, fmt.Errorf("git mode ro does not take a worktree")
	case in.Config.Git == "worktree" && in.Worktree == nil:
		return Plan{}, fmt.Errorf("git mode worktree needs the worktree's git dirs")
	case in.Config.Git != "ro" && in.Config.Git != "worktree":
		return Plan{}, fmt.Errorf("unknown git mode %q", in.Config.Git)
	}
	var p Plan
	p.Mounts = append(p.Mounts, Mount{Src: in.Root, Dst: in.Root, Relabel: true})
	// Read-only overlays of the deny-list (spec 5.1, 5.2). They lie under
	// the :z project mount, so they need no relabel of their own.
	for _, rel := range in.Deny {
		path := filepath.Join(in.Root, rel)
		if filepath.IsAbs(rel) || path == in.Root || !strings.HasPrefix(path, in.Root+"/") {
			return Plan{}, fmt.Errorf("deny-list entry %q is outside the project", rel)
		}
		p.Mounts = append(p.Mounts, Mount{Src: path, Dst: path, RO: true})
	}
	if in.Worktree != nil {
		git, err := gitMounts(*in.Worktree)
		if err != nil {
			return Plan{}, err
		}
		p.Mounts = append(p.Mounts, git...)
	}
	for _, m := range in.Config.Mounts {
		p.Mounts = append(p.Mounts, Mount{Src: m.Src, Dst: m.Dst, RO: m.RO, Relabel: true})
	}
	if in.Binary == "" {
		return Plan{}, fmt.Errorf("no agent-sandbox binary to mount")
	}
	p.Mounts = append(p.Mounts, Mount{Src: in.Binary, Dst: BinaryPath, RO: true, Relabel: true})

	addVolume := func(suffix, dst string, home bool) error {
		name := VolumeName(in.ID, suffix)
		v := Volume{Name: name, Home: home}
		m := Mount{Src: name, Dst: dst, Volume: true}
		if in.VolumesDir != "" {
			dir, err := volstore.VolumeDir(in.VolumesDir, in.ID, suffix)
			if err != nil {
				return err
			}
			v.Dir = dir
			m = Mount{Src: dir, Dst: dst, HostVolume: true}
		}
		p.Volumes = append(p.Volumes, v)
		p.Mounts = append(p.Mounts, m)
		return nil
	}
	if err := addVolume("home", in.Home, true); err != nil {
		return Plan{}, err
	}
	for _, preset := range in.Config.Caches {
		for _, cv := range config.CachePresets[preset] {
			if err := addVolume(cv.Suffix, cv.Dst, false); err != nil {
				return Plan{}, err
			}
			p.Env = append(p.Env, cv.EnvVar+"="+cv.Dst)
		}
	}
	return p, nil
}

// OverlayAncestors returns every guest ancestor directory of a read-only
// overlay under a writable host bind or host-backed volume that must be made
// a mountpoint (spec 4.1, 12.3, 12.4). Apple container applies them as
// recursive self-binds inside the guest in _init, where PID 1 still has
// CAP_SYS_ADMIN. Runtime named volumes are skipped (Linux containers drop
// CAP_SYS_ADMIN and those paths live only inside the session-owned volume).
func OverlayAncestors(ms []Mount) []string {
	seen := map[string]bool{}
	var out []string
	for i, m := range ms {
		if !m.RO || m.Volume {
			continue
		}
		best := -1
		for j, o := range ms {
			if j == i || o.Dst == m.Dst || !fspath.Within(m.Dst, o.Dst) {
				continue
			}
			if best < 0 || len(o.Dst) > len(ms[best].Dst) {
				best = j
			}
		}
		if best < 0 {
			continue
		}
		p := ms[best]
		if p.RO {
			continue
		}
		if p.Volume {
			continue
		}
		rel := strings.TrimPrefix(strings.TrimPrefix(m.Dst, p.Dst), "/")
		comps := strings.Split(rel, "/")
		cur := p.Dst
		for k := 1; k < len(comps); k++ {
			if comps[k-1] == "" {
				continue
			}
			cur = filepath.Join(cur, comps[k-1])
			occupied := false
			for _, o := range ms {
				if o.Dst == cur {
					occupied = true
					break
				}
			}
			if occupied || seen[cur] {
				continue
			}
			seen[cur] = true
			out = append(out, cur)
		}
	}
	slices.Sort(out)
	return out
}

// ProvidedInPlace reports whether the guest path m.Dst is served by a host
// bind of m.Src itself. The mount that provides a guest path is the deepest
// one covering it, volumes included: a volume in between shadows an outer
// bind, and a bind of another directory shows that directory's file, not
// m.Src. Only when the provider is a host bind that maps the path to exactly
// m.Src can _init remount the file read-only in place (Apple mounts nested
// destinations by depth, not argv order; verified); everything else is
// staged, which is always safe. Equal destinations are ambiguous and staged.
// skip is the index of m in ms.
func ProvidedInPlace(m Mount, ms []Mount, skip int) bool {
	best := -1
	for i, o := range ms {
		if i == skip || o.Dst == BinaryPath || o.Dst == m.Dst || !fspath.Within(m.Dst, o.Dst) {
			continue
		}
		if best < 0 || len(o.Dst) > len(ms[best].Dst) {
			best = i
		} else if len(o.Dst) == len(ms[best].Dst) {
			return false
		}
	}
	if best < 0 || ms[best].Volume || ms[best].HostVolume {
		return false
	}
	p := ms[best]
	rel := strings.TrimPrefix(strings.TrimPrefix(m.Dst, p.Dst), "/")
	return filepath.Join(p.Src, rel) == m.Src
}

// gitMounts mounts the main .git read-only with narrow writable openings
// (spec 5.3). Only the .git is mounted, not the main checkout's files.
// Security-critical: each rw opening must be followed by the ro mounts that
// carve its sensitive parts back out.
func gitMounts(g GitMount) ([]Mount, error) {
	worktrees := filepath.Join(g.GitDir, "worktrees")
	if !strings.HasPrefix(g.AdminDir, worktrees+"/") || strings.Contains(strings.TrimPrefix(g.AdminDir, worktrees+"/"), "/") {
		return nil, fmt.Errorf("worktree admin dir %s is not directly under %s", g.AdminDir, worktrees)
	}
	at := func(rel string) string { return filepath.Join(g.GitDir, rel) }
	in := func(rel string) string { return filepath.Join(g.AdminDir, rel) }
	ms := []Mount{
		// The base layer: everything, including unknown and future paths, ro.
		{Src: g.GitDir, Dst: g.GitDir, RO: true, Relabel: true},
		// New loose objects from commits.
		{Src: at("objects"), Dst: at("objects")},
		// History and alternates stay untouchable.
		{Src: at("objects/pack"), Dst: at("objects/pack"), RO: true},
		{Src: at("objects/info"), Dst: at("objects/info"), RO: true},
		// Only asb/* branches can move.
		{Src: at("refs/heads/asb"), Dst: at("refs/heads/asb")},
		{Src: at("logs/refs/heads/asb"), Dst: at("logs/refs/heads/asb")},
		// HEAD, index, per-worktree refs, ORIG_HEAD, logs.
		{Src: g.AdminDir, Dst: g.AdminDir},
		// They would redirect host git run inside the worktree.
		{Src: in("commondir"), Dst: in("commondir"), RO: true},
		{Src: in("gitdir"), Dst: in("gitdir"), RO: true},
	}
	if g.ConfigWorktree {
		ms = append(ms, Mount{Src: in("config.worktree"), Dst: in("config.worktree"), RO: true})
	}
	return ms, nil
}
