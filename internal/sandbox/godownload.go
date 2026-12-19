package sandbox

import (
	"fmt"
	"slices"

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

// GoModCache is where the go-mod cache volume is mounted.
const GoModCache = "/cache/go-mod"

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
		"GOTOOLCHAIN=auto",
		"HOME=/tmp",
	}
}

// GoDownloadCommand is the command the container runs. The tree is
// read-only and go mod download may want to add requirements to go.mod, so
// for a module it works on copies in /tmp (-modfile also moves go.sum there);
// relative replace paths still resolve against the tree. A go.work
// workspace is downloaded as it is.
// In workspace mode go writes go.work.sum next to go.work, which the
// read-only tree refuses: it gets a writable copy with absolute use paths.
var GoDownloadCommand = []string{"sh", "-c",
	`if [ -f go.mod ] && [ ! -f go.work ]; then cp go.mod /tmp/asb.mod && { [ ! -f go.sum ] || cp go.sum /tmp/asb.sum; } && exec go mod download -modfile=/tmp/asb.mod; fi
if [ -f go.work ]; then w=$(mktemp); sed -e "s#^\([[:space:]]*use[[:space:]]*\)\.\$#\1$PWD#" -e "s#^\([[:space:]]*use[[:space:]]*\)\./#\1$PWD/#" -e "s#^\([[:space:]]*\)\./#\1$PWD/#" -e "s#=> \./#=> $PWD/#g" go.work > "$w"; { [ ! -f go.work.sum ] || cp go.work.sum "$w.sum"; }; export GOWORK="$w"; fi
exec go mod download`}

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
