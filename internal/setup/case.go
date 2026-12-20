package setup

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"k8c.io/agent-sandbox/internal/fspath"
	"k8c.io/agent-sandbox/internal/shellquote"
)

// CaseProbes detects the host's volumes and performs the APFS add. The app
// implements it with fspath, diskutil and os; tests inject a fake.
type CaseProbes interface {
	HomeCaseSensitive() (bool, error)
	CaseSensitiveVolumes() ([]string, error)
	BootAPFSContainer(ctx context.Context) (string, error)
	VolumeExists(name string) (bool, error)
	AddVolume(ctx context.Context, container, name string) error
	VolumeCaseSensitive(name string) (bool, error)
}

// CaseSensitivityStep is setup step 2 (spec 13.2): it explains the
// case-insensitive APFS trade-off and offers a case-sensitive volume, the
// opt-in, or a skip. It is quiet when the home volume is already
// case-sensitive or the opt-in is set. A mistake in the create flow prints
// why and returns to the menu instead of aborting setup.
func CaseSensitivityStep(ctx context.Context, o Options) error {
	if o.AllowCaseInsensitive {
		o.Prompter.Printf("  ✓ case sensitivity: allow_case_insensitive_fs is set")
		return nil
	}
	if o.CaseProbes == nil {
		return nil
	}
	homeCS, err := o.CaseProbes.HomeCaseSensitive()
	if err != nil {
		o.Prompter.Printf("  ! couldn't check the home volume's case sensitivity: %v", err)
	} else if homeCS {
		o.Prompter.Printf("  ✓ case sensitivity: the home volume is case-sensitive")
		return nil
	}

	container, containerErr := o.CaseProbes.BootAPFSContainer(ctx)
	if containerErr != nil {
		o.Prompter.Printf("  ! couldn't find the boot APFS container: %v", containerErr)
	}
	o.Prompter.Printf("Case-sensitive volumes")
	o.Prompter.Printf("  On this volume .ENVRC and .envrc are the same file, so read-only")
	o.Prompter.Printf("  protection of files like .envrc and .git/config can be bypassed.")
	o.Prompter.Printf("  With allow_case_insensitive_fs, such changes are reported after a")
	o.Prompter.Printf("  session, not blocked. A case-sensitive APFS volume shares free space")
	o.Prompter.Printf("  with the main disk, needs no repartitioning, and keeps protection.")
	warnedVolumes := false
	warnedUnusable := map[string]bool{}
	for {
		listed, err := o.CaseProbes.CaseSensitiveVolumes()
		if err != nil && !warnedVolumes {
			o.Prompter.Printf("  ! couldn't list case-sensitive volumes: %v", err)
			warnedVolumes = true
		}
		// A run refuses a project under a path the mount syntax cannot
		// express, so such a volume is never offered as projects_dir.
		var vols []string
		for _, v := range listed {
			if bad := fspath.MountPathBadChars(v, "darwin"); bad != "" {
				if !warnedUnusable[v] {
					o.Prompter.Printf("  ! %s cannot hold projects: its path contains %q, which Apple container's --mount syntax cannot express", v, bad)
					warnedUnusable[v] = true
				}
				continue
			}
			vols = append(vols, v)
		}
		options := caseOptions(len(vols) > 0, containerErr == nil)
		choice, err := o.Prompter.Choose("How should agent-sandbox handle the case-insensitive disk?", options)
		if err != nil {
			return err
		}
		var allowIndex int
		switch {
		case containerErr == nil && len(vols) == 0:
			if choice == 0 {
				done, err := createCaseVolume(ctx, o, container)
				if err != nil {
					return err
				}
				if done {
					return nil
				}
				continue
			}
			allowIndex = 1
		case len(vols) > 0:
			if choice == 0 {
				vol := vols[0]
				if len(vols) > 1 {
					i, err := o.Prompter.Choose("Which volume should projects go to?", vols)
					if err != nil {
						return err
					}
					vol = vols[i]
				}
				return useCaseVolume(o, vol, "Case sensitivity: using "+vol, "")
			}
			allowIndex = 1
		default:
			allowIndex = 0
		}
		switch choice {
		case allowIndex:
			done, err := allowCaseInsensitive(o)
			if err != nil {
				return err
			}
			if done {
				return nil
			}
			continue
		default:
			o.Prompter.Printf("  Runs in projects on this disk will be refused until one of the")
			o.Prompter.Printf("  above is done; `agent-sandbox doctor` shows the status.")
			return nil
		}
	}
}

func caseOptions(hasExisting, canCreate bool) []string {
	var options []string
	if canCreate && !hasExisting {
		options = append(options, "Create a case-sensitive volume (recommended)")
	} else if hasExisting {
		options = append(options, "Use an existing case-sensitive volume")
	}
	return append(options,
		"Allow the case-insensitive disk",
		"Skip",
	)
}

// createCaseVolume returns true when the volume was created and recorded,
// false to return to the menu (declined, failed or not case-sensitive).
func createCaseVolume(ctx context.Context, o Options, container string) (bool, error) {
	name := ""
	attempt := 0
	for {
		// Only the first question offers the default: a Terminal answers
		// Enter with it, so offering it again after a rejection would repeat
		// the rejected name and an empty retry could never be refused.
		def := "Code"
		if attempt > 0 {
			def = ""
		}
		input, err := o.Prompter.Input("Volume name", def)
		if err != nil {
			return false, err
		}
		name = strings.TrimSpace(input)
		if name == "" {
			if attempt > 0 {
				o.Prompter.Printf("  A volume name cannot be empty; try again.")
				continue
			}
			name = "Code"
		}
		attempt++
		switch {
		case strings.HasPrefix(name, "."), strings.HasPrefix(name, "-"):
			o.Prompter.Printf("  A volume name cannot start with '.' or '-'; try again.")
			continue
		case strings.ContainsAny(name, "/:\n"):
			o.Prompter.Printf("  A volume name cannot contain '/', ':' or a newline; try again.")
			continue
		case fspath.MountPathBadChars(name, "darwin") != "":
			// A run refuses a project under such a path (CheckRoot).
			o.Prompter.Printf("  A volume name cannot contain '=' or ',' (Apple container's --mount syntax cannot express them); try again.")
			continue
		}
		exists, err := o.CaseProbes.VolumeExists(name)
		if err != nil {
			return false, err
		}
		if exists {
			o.Prompter.Printf("  /Volumes/%s already exists; choose another name.", name)
			continue
		}
		break
	}

	quoted := shellquote.Quote(name)
	cmd := fmt.Sprintf("diskutil apfs addVolume %s \"Case-sensitive APFS\" %s", container, quoted)
	o.Prompter.Printf("  %s", cmd)
	ok, err := o.Prompter.Confirm("Create it now?", false)
	if err != nil {
		return false, err
	}
	if !ok {
		o.Prompter.Printf("  Nothing changed.")
		return false, nil
	}
	if err := o.CaseProbes.AddVolume(ctx, container, name); err != nil {
		o.Prompter.Printf("  ! creating the volume failed: %v", err)
		o.Prompter.Printf("  Run it yourself in Terminal (it may ask for an admin password):")
		o.Prompter.Printf("    %s", cmd)
		ok, err := o.Prompter.Confirm("Re-check now?", true)
		if err != nil {
			return false, err
		}
		if !ok {
			return false, nil
		}
		exists, err := o.CaseProbes.VolumeExists(name)
		if err != nil {
			return false, err
		}
		if !exists {
			o.Prompter.Printf("  /Volumes/%s is still missing.", name)
			return false, nil
		}
		cs, err := o.CaseProbes.VolumeCaseSensitive(name)
		if err != nil {
			o.Prompter.Printf("  couldn't check /Volumes/%s: %v", name, err)
			return false, nil
		}
		if !cs {
			o.Prompter.Printf("  /Volumes/%s exists but is not case-sensitive; not deleting it.", name)
			return false, nil
		}
		return caseVolumeSuccess(o, name)
	}
	cs, err := o.CaseProbes.VolumeCaseSensitive(name)
	if err != nil {
		o.Prompter.Printf("  couldn't verify /Volumes/%s: %v", name, err)
		return false, nil
	}
	if !cs {
		o.Prompter.Printf("  /Volumes/%s exists but is not case-sensitive; not deleting it.", name)
		return false, nil
	}
	return caseVolumeSuccess(o, name)
}

func quotedVolumePath(name string) string {
	if shellquote.Quote(name) == name {
		return "/Volumes/" + name
	}
	return shellquote.Quote("/Volumes/" + name)
}

func caseVolumeSuccess(o Options, name string) (bool, error) {
	o.Prompter.Printf("  ✓ /Volumes/%s is case-sensitive", name)
	// Spec 13.2: what a new volume means for the rest of the Mac.
	o.Prompter.Printf("  It is a separate volume: Spotlight indexes it on its own, and Time Machine backs it up")
	o.Prompter.Printf("  (it includes it by default; exclude it in System Settings if you do not want that).")
	o.Prompter.Printf("  Existing projects stay where they are: move them there, or let agent-sandbox clone them.")
	err := useCaseVolume(o, "/Volumes/"+name, "Case sensitivity: /Volumes/"+name,
		"delete the volume with `diskutil apfs deleteVolume "+quotedVolumePath(name)+"` once it is empty (this erases it)")
	return err == nil, err
}

// useCaseVolume records vol as projects_dir: a run in a project on the
// case-insensitive disk then offers to clone it there. The summary's undo
// removes projects_dir, plus extraUndo when not empty.
func useCaseVolume(o Options, vol, summary, extraUndo string) error {
	applied, err := EditGlobalConfig(o.Paths, []ConfigEdit{{Key: "projects_dir", Value: strconv.Quote(vol)}}, o.Prompter)
	if err != nil {
		return err
	}
	if len(applied) == 0 {
		// The user kept an existing projects_dir: do not claim it changed.
		o.Prompter.Printf("  Nothing changed.")
		return nil
	}
	o.Prompter.Printf("  Projects go to %s: running agent-sandbox in a project on the", vol)
	o.Prompter.Printf("  case-insensitive disk offers to clone it there and continue.")
	undo := "remove projects_dir from the global config"
	if extraUndo != "" {
		undo += "; " + extraUndo
	}
	o.Summary.Add(summary, undo)
	return nil
}

func allowCaseInsensitive(o Options) (bool, error) {
	ok, err := o.Prompter.Confirm("Set allow_case_insensitive_fs = true in the global config?", false)
	if err != nil {
		return false, err
	}
	if !ok {
		o.Prompter.Printf("  Nothing changed.")
		return false, nil
	}
	applied, err := EditGlobalConfig(o.Paths, []ConfigEdit{{Key: "allow_case_insensitive_fs", Value: "true"}}, o.Prompter)
	if err != nil {
		return false, err
	}
	if len(applied) == 0 {
		o.Prompter.Printf("  Nothing changed.")
		return false, nil
	}
	o.Summary.Add("Case sensitivity: allow_case_insensitive_fs = true",
		"remove allow_case_insensitive_fs from the global config")
	return true, nil
}
