package sandbox

import (
	"fmt"
	"slices"

	"k8c.io/agent-sandbox/internal/config"
	"k8c.io/agent-sandbox/internal/labels"
)

// GoDownload describes the short-lived container that downloads a Go
// project's modules into its module cache before an allowlist-mode sandbox
// starts (spec 4.5): large module and toolchain zips are served from
// storage.googleapis.com, which the allowlist leaves out because anyone can
// create a bucket there. The container runs only the go command, with full
// network but no home volume, no secrets and the project read-only.
type GoDownload struct {
	Image   string // the project image
	Tree    string // the mounted tree: project root or worktree
	Volume  string // the go-mod cache volume
	UID     int
	GID     int
	Network string // Apple container: the sandbox's own network
	Relabel bool   // podman: the tree mount needs ":z" (as in the mount plan)
	// Labels mark the container as a one-shot helper of the go-mod volume,
	// so an interrupted run is prunable and stays out of status/stop.
	Labels map[string]string
}

// GoModCache is where the go-mod cache volume is mounted: the "go" cache
// preset's destination.
const GoModCache = config.GoModCacheDst

// GoDownloadEnv pins every Go setting that chooses where modules come from,
// overriding the image's ENV: proxy.golang.org only (no "direct", and GOVCS
// turns version-control fetches off), the checksum database on, no GOENV file
// and nothing private or insecure. go.mod is the agent's and can name any
// module path; with these settings that reaches proxy.golang.org only, which
// the allowlist allows anyway.
func GoDownloadEnv() []string {
	return []string{
		"GOMODCACHE=" + GoModCache,
		"GOPROXY=https://proxy.golang.org",
		"GOSUMDB=sum.golang.org",
		"GOVCS=*:off",
		"GOENV=off",
		"GOFLAGS=",
		"GOPRIVATE=",
		"GONOPROXY=",
		"GONOSUMDB=",
		"GOINSECURE=",
		// Never a toolchain switch from the shared, session-writable cache:
		// GoDownloadCommand selects one against a private cache.
		"GOTOOLCHAIN=local",
		"HOME=/tmp",
	}
}

// goWorkAbs is the awk program that writes go.work with every relative path
// made absolute under the tree (ENVIRON["ASB_TREE"], never interpolated into
// the program, so no path character can change it). Go resolves a relative
// go.work path against the go.work file's directory, which for the writable
// copy is /tmp: every `use` path (single or in a block, bare, "quoted" or
// `raw`) that does not start with / and every replacement target that is a
// directory (".", "..", "./x", "../x") is rewritten as a quoted absolute
// path; module replacements, comments and everything else are kept. A path it
// cannot requote (a backslash or double quote in it) is left unchanged.
const goWorkAbs = `function abs(p) { while (substr(p, 1, 2) == "./") p = substr(p, 3); if (p == ".") return T; return T "/" p }
function rw(s, dirOnly,   ws, rest, c, j, v, after) {
	match(s, /^[ \t]*/); ws = substr(s, 1, RLENGTH); rest = substr(s, RLENGTH + 1)
	c = substr(rest, 1, 1)
	if (rest == "" || substr(rest, 1, 2) == "//") return s
	if (c == "\"" || c == BQ) {
		j = index(substr(rest, 2), c); if (j == 0) return s
		v = substr(rest, 2, j - 1); after = substr(rest, j + 2)
	} else if (match(rest, /[ \t]/)) { v = substr(rest, 1, RSTART - 1); after = substr(rest, RSTART) } else { v = rest; after = "" }
	if (substr(v, 1, 1) == "/") return s
	if (dirOnly && !(v == "." || v == ".." || substr(v, 1, 2) == "./" || substr(v, 1, 3) == "../")) return s
	v = abs(v)
	if (index(v, "\\") || index(v, "\"")) return s
	return ws "\"" v "\"" after
}
function rep(s,   i) { i = index(s, "=>"); if (!i) return s; return substr(s, 1, i + 1) rw(substr(s, i + 2), 1) }
BEGIN { T = ENVIRON["ASB_TREE"]; BQ = sprintf("%c", 96) }
inuse && /^[ \t]*\)/ { inuse = 0; print; next }
inrep && /^[ \t]*\)/ { inrep = 0; print; next }
inuse { print rw($0, 0); next }
inrep { print rep($0); next }
/^[ \t]*use[ \t]*\(/ { inuse = 1; print; next }
/^[ \t]*replace[ \t]*\(/ { inrep = 1; print; next }
/^[ \t]*use[ \t"]/ { match($0, /^[ \t]*use/); print substr($0, 1, RLENGTH) rw(substr($0, RLENGTH + 1), 0); next }
/^[ \t]*replace[ \t]/ { print rep($0); next }
{ print }`

// GoDownloadCommand is the command the container runs. The tree is
// read-only and go mod download may want to add requirements to go.mod, so
// for a module it works on copies in a temp dir (-modfile also moves go.sum
// there);
// relative replace paths still resolve against the tree. A go.work
// workspace is downloaded as it is.
// In workspace mode go writes go.work.sum next to go.work, which the
// read-only tree refuses: it gets a writable copy whose relative paths
// goWorkAbs makes absolute.
//
// The go-mod cache is session-writable, and Go runs an extracted toolchain
// from its module cache without re-hashing it (it checks only the .ziphash
// file, whose h1 sum is public). This full-network container therefore never
// runs a go binary from the shared cache: the image's go selects the
// toolchain (GOTOOLCHAIN=auto, `go env GOROOT`) against a fresh private
// GOMODCACHE in the container's /tmp, so a toolchain go.mod or go.work asks
// for is downloaded and checked against sum.golang.org there; the download
// runs that binary with GOTOOLCHAIN=local, and the verified toolchain zip is
// copied into the shared cache (best effort) so the sessions' own go can
// switch without reaching the zip's host.
var GoDownloadCommand = []string{"sh", "-c",
	`if [ -f go.mod ] && [ ! -f go.work ]; then m=$(mktemp -d) && cp go.mod "$m/asb.mod" && { [ ! -f go.sum ] || cp go.sum "$m/asb.sum"; } || exit 1; set -- "-modfile=$m/asb.mod"; fi
if [ -f go.work ]; then w=$(mktemp) && ASB_TREE="$PWD" awk '` + goWorkAbs + `' go.work > "$w" || exit 1; { [ ! -f go.work.sum ] || cp go.work.sum "$w.sum"; }; export GOWORK="$w"; fi
tc=$(mktemp -d) && root=$(GOMODCACHE="$tc" GOTOOLCHAIN=auto go env GOROOT) || exit 1
g=go
case "$root" in "$tc"/*)
	g="$root/bin/go"
	v=golang.org/toolchain/@v; { mkdir -p "$GOMODCACHE/cache/download/$v" && cp -f "$tc/cache/download/$v"/* "$GOMODCACHE/cache/download/$v"/; } 2>/dev/null ;;
esac
exec "$g" mod download "$@"`}

// GoDownloadArgs is the podman argv for the download container.
func GoDownloadArgs(in GoDownload) []string {
	tree := in.Tree + ":" + in.Tree + ":ro"
	if in.Relabel {
		tree += ",z"
	}
	args := []string{
		"run", "--rm", "--userns=keep-id", "--user", fmt.Sprintf("%d:%d", in.UID, in.GID),
		"--cap-drop=all", "--security-opt", "no-new-privileges", "--network", "pasta",
	}
	args = append(args, labels.Args(in.Labels)...)
	args = append(args, "-v", in.Volume+":"+GoModCache, "-v", tree, "-w", in.Tree)
	for _, e := range GoDownloadEnv() {
		args = append(args, "--env", e)
	}
	return append(append(args, in.Image), slices.Clone(GoDownloadCommand)...)
}
