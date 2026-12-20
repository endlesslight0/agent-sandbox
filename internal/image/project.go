package image

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"k8c.io/agent-sandbox/internal/engine"
	"k8c.io/agent-sandbox/internal/flock"
	"k8c.io/agent-sandbox/internal/labels"
	"k8c.io/agent-sandbox/internal/treehash"
)

// ProjectRepoPrefix starts the repository of every project's image tags.
const ProjectRepoPrefix = "localhost/asb-"

// ProjectRepo returns the repository of a project's image tags.
func ProjectRepo(projectID string) string {
	return ProjectRepoPrefix + projectID
}

// CheckProjectContainerfile requires the final stage to build on the base
// image: FROM ${BASE_IMAGE} (or $BASE_IMAGE). Earlier stages may use other
// images.
func CheckProjectContainerfile(b []byte) error {
	last := ""
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 || !strings.EqualFold(f[0], "FROM") {
			continue
		}
		args := f[1:]
		for len(args) > 0 && strings.HasPrefix(args[0], "--") {
			args = args[1:]
		}
		if len(args) > 0 {
			last = args[0]
		}
	}
	if last != "${BASE_IMAGE}" && last != "$BASE_IMAGE" {
		return errors.New("the final stage of .agent-sandbox/Containerfile must be FROM ${BASE_IMAGE}, with ARG BASE_IMAGE before it")
	}
	return nil
}

// ProjectTag returns the project image tag: the first 16 hex characters of
// sha256 over the base image ID and the context's tree hash.
func ProjectTag(projectID, baseImageID, contextDir string) (string, error) {
	tree, err := treehash.Dir(contextDir)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(baseImageID + "\x00" + tree))
	return ProjectRepo(projectID) + ":" + hex.EncodeToString(sum[:])[:16], nil
}

// ProjectInput describes one project image build.
type ProjectInput struct {
	ProjectID   string
	ProjectRoot string // recorded in a label, so prune can find images of deleted projects
	ContextDir  string // the trusted snapshot of .agent-sandbox/
	BaseTag     string
	BaseImageID string
	WorkDir     string // holds the build lock
}

// ProjectBuildSpec returns the project image build. The base image is
// local, so --pull only disables the cache here; build --pull refreshes the
// base image itself.
func ProjectBuildSpec(tag string, in ProjectInput, opts BuildOptions) engine.BuildSpec {
	return engine.BuildSpec{
		Tag: tag, ContextDir: in.ContextDir, File: filepath.Join(in.ContextDir, "Containerfile"),
		BuildArgs: []string{"BASE_IMAGE=" + in.BaseTag},
		Labels:    labels.ProjectImage(in.ProjectRoot, in.ProjectID),
		Pull:      opts.Pull, NoCache: opts.NoCache,
	}
}

// EnsureProject returns the project image tag, building it if missing or
// if force is set. After a build, older tags of the project's image that no
// container uses are removed. A failed build never touches a running
// container.
func EnsureProject(ctx context.Context, c engine.Engine, in ProjectInput, opts BuildOptions, force bool, out io.Writer) (string, error) {
	cf, err := os.ReadFile(filepath.Join(in.ContextDir, "Containerfile"))
	if err != nil {
		return "", err
	}
	if err := CheckProjectContainerfile(cf); err != nil {
		return "", err
	}
	tag, err := ProjectTag(in.ProjectID, in.BaseImageID, in.ContextDir)
	if err != nil {
		return "", err
	}

	unlock, err := flock.Lock(filepath.Join(in.WorkDir, "build-"+in.ProjectID+".lock"))
	if err != nil {
		return "", err
	}
	defer unlock()

	if !force {
		ok, err := c.ImageExists(ctx, tag)
		if err != nil {
			return "", err
		}
		if ok {
			return tag, nil
		}
	}
	fmt.Fprintf(out, "agent-sandbox: building %s\n", tag)
	if err := c.Build(ctx, engine.Stdio{Out: out, Err: out}, ProjectBuildSpec(tag, in, opts)); err != nil {
		return "", fmt.Errorf("project image build failed: %w", err)
	}
	pruneProject(ctx, c, in.ProjectID, tag)
	return tag, nil
}

// pruneProject removes the project's other image tags. Podman refuses to
// remove an image a container uses, which keeps running sandboxes intact.
func pruneProject(ctx context.Context, c engine.Engine, projectID, keep string) {
	repo := ProjectRepo(projectID)
	ims, err := c.ListImages(ctx)
	if err != nil {
		return
	}
	for _, im := range ims {
		for _, ref := range im.RepoTags {
			if ref == keep || !strings.HasPrefix(ref, repo+":") {
				continue
			}
			_ = c.ImageRemove(ctx, ref)
		}
	}
}
