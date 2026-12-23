// Command agent-sandbox runs AI coding agents in a per-project rootless podman
// sandbox. See docs/specs/2026-11-12-agent-sandbox-design.md.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"sync/atomic"
	"syscall"

	"k8c.io/agent-sandbox/internal/app"
	"k8c.io/agent-sandbox/internal/config"
	"k8c.io/agent-sandbox/internal/credstore"
	"k8c.io/agent-sandbox/internal/image"
	"k8c.io/agent-sandbox/internal/initd"
	"k8c.io/agent-sandbox/internal/proxy"
	"k8c.io/agent-sandbox/internal/prune"

	"github.com/spf13/cobra"
)

// commands are the implementations the CLI dispatches to; tests replace them.
type commands struct {
	run          func(context.Context, app.RunOptions) (int, error)
	build        func(context.Context, image.BuildOptions) error
	trust        func(context.Context) error
	status       func(ctx context.Context, all bool, out io.Writer) error
	stop         func(ctx context.Context, name string, all bool, out io.Writer) error
	worktreeList func(ctx context.Context, out io.Writer) error
	worktreeRm   func(ctx context.Context, name string, force, deleteBranch bool, out io.Writer) error
	scaffold     func(ctx context.Context, o app.InitOptions, out io.Writer) error
	prune        func(ctx context.Context, o app.PruneOptions, out io.Writer) error
	login        func(ctx context.Context, o app.LoginOptions, out io.Writer) error
	logout       func(ctx context.Context, name string, out io.Writer) error
	profiles     func(ctx context.Context, out io.Writer) error
	session      func(uid, gid int, cmd []string, log io.Writer) int
}

func main() {
	os.Exit(runWithSignals(os.Args[1:], os.Stderr, commands{
		run:          app.Run,
		build:        app.Build,
		trust:        app.Trust,
		status:       app.Status,
		stop:         app.Stop,
		worktreeList: app.WorktreeList,
		worktreeRm:   app.WorktreeRm,
		scaffold:     app.Init,
		prune:        app.Prune,
		login:        app.Login,
		logout:       app.Logout,
		profiles:     app.Profiles,
		session:      initd.SessionMain,
	}))
}

// runWithSignals wires SIGINT/SIGTERM to context cancellation for the main
// run command during startup, so an interrupted startup ends its ready wait,
// removes a container it started, and returns context.Canceled instead of
// dying abruptly and leaving the container and staged copies behind. A second
// signal during startup restores the default disposition and terminates a
// command that ignores the context.
//
// Once the session starts, app.Run calls RunOptions.OnSession and signals are
// no longer fatal: they still reach this handler, so they never kill the
// wrapper, and the wrapper always survives to run the post-session scan,
// which is bounded. The first one still cancels the run context, which only a
// startup that follows the session (the idle-race retry) observes; that retry
// calls RunOptions.OnRetry and re-arms the startup handling above. The session
// handles its signals itself (engine.CLI.Stream forwards SIGTERM/SIGHUP;
// Ctrl-C reaches it through the terminal).
//
// Other user commands (trust, prune, build, ...) and hidden internal commands
// keep the default signal disposition (login restores the terminal itself
// when a signal arrives during hidden input): _init has its own signal.Notify loop,
// _proxy must die on SIGTERM so _init notices via SIGCHLD, _session execs,
// and _sessions and _ready are short probes.
func runWithSignals(args []string, stderr io.Writer, cmds commands) int {
	if !usesSignalContext(args) {
		return runContext(context.Background(), args, stderr, cmds)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sigs := make(chan os.Signal, 2)
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigs)
	done := make(chan struct{})
	defer close(done)
	var inSession atomic.Bool
	retryArmed := make(chan struct{}, 1)
	go func() {
		cancelled := false
		for {
			var sig os.Signal
			select {
			case <-done:
				return
			case <-retryArmed:
				// The idle-race retry is startup again: first signal
				// cancels, second terminates.
				cancelled = false
				continue
			case sig = <-sigs:
			}
			switch {
			case inSession.Load():
				// The session owns signals: keep the wrapper alive so the
				// post-session scan always runs. The first one still cancels
				// the run context, which only a startup that follows the
				// session (the idle-race retry) observes.
				if !cancelled {
					cancelled = true
					cancel()
				}
			case !cancelled:
				cancelled = true
				cancel()
			default:
				signal.Stop(sigs)
				signal.Reset(os.Interrupt, syscall.SIGTERM)
				if s, ok := sig.(syscall.Signal); ok {
					_ = syscall.Kill(os.Getpid(), s)
				}
				os.Exit(1)
			}
		}
	}()
	if run := cmds.run; run != nil {
		cmds.run = func(ctx context.Context, o app.RunOptions) (int, error) {
			o.OnSession = func() { inSession.Store(true) }
			o.OnRetry = func() {
				inSession.Store(false)
				select {
				case retryArmed <- struct{}{}:
				default:
				}
			}
			return run(ctx, o)
		}
	}
	return runContext(ctx, args, stderr, cmds)
}

// usesSignalContext reports whether args invoke the main run command, which
// should translate SIGINT/SIGTERM into context cancellation. Subcommands
// (including the hidden internal ones) keep the default signal behavior.
func usesSignalContext(args []string) bool {
	subcommands := map[string]bool{
		"init": true, "trust": true, "build": true, "status": true,
		"stop": true, "worktree": true, "prune": true,
		"login": true, "logout": true, "profiles": true,
		"_init": true, "_proxy": true, "_session": true, "_sessions": true, "_ready": true,
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			return true
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			switch a {
			case "-n", "--name", "--git", "--profile":
				i++ // flag value
			}
			continue
		}
		if subcommands[a] {
			return false
		}
		// Unknown positional: the root command refuses it before running.
		return true
	}
	return true
}

// run executes the CLI without signal handling; tests use it directly.
func run(args []string, stderr io.Writer, cmds commands) int {
	return runContext(context.Background(), args, stderr, cmds)
}

// runContext executes the CLI and returns the process exit code: the
// session's exit code, or 1 for wrapper errors.
func runContext(ctx context.Context, args []string, stderr io.Writer, cmds commands) int {
	code := 0
	root := newRootCmd(&code, cmds)
	root.SetArgs(args)
	root.SetErr(stderr)
	if err := root.ExecuteContext(ctx); err != nil {
		fmt.Fprintf(stderr, "agent-sandbox: %v\n", err)
		if code == 0 {
			code = 1
		}
	}
	return code
}

func newRootCmd(code *int, cmds commands) *cobra.Command {
	var name, git, profile string
	var strict, gc, replace bool
	root := &cobra.Command{
		Use:           "agent-sandbox [-n NAME [--git MODE]] [--profile PROFILE] [--strict] [--gc] [--replace] [-- CMD ARGS...]",
		Short:         "Run AI coding agents in a per-project rootless podman sandbox",
		SilenceUsage:  true,
		SilenceErrors: true,
		// Unknown positional arguments are an error, so they are never
		// mistaken for a command (spec 2.3).
		Args: func(cmd *cobra.Command, args []string) error {
			if len(args) > 0 && cmd.ArgsLenAtDash() != 0 {
				return fmt.Errorf("unexpected argument %q; put the command after --", args[0])
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 {
				args = nil
			}
			// A one-off git mode needs its own sandbox name, so it never
			// collides with the config's mode on the default sandbox.
			if cmd.Flags().Changed("git") && !cmd.Flags().Changed("name") {
				return errors.New("--git requires -n NAME")
			}
			c, err := cmds.run(cmd.Context(), app.RunOptions{
				Name: name, Cmd: args, Strict: strict, GC: gc, Replace: replace, Git: git,
				Profile: profile, ProfileSet: cmd.Flags().Changed("profile"),
			})
			*code = c
			return err
		},
	}
	root.Flags().StringVarP(&name, "name", "n", "default", "sandbox name")
	root.Flags().StringVar(&git, "git", "", "git mode for this run, overriding the config: ro or worktree (requires -n)")
	root.Flags().BoolVar(&strict, "strict", false, "refuse to start while findings of an earlier post-session scan still exist")
	root.Flags().BoolVar(&gc, "gc", false, "worktree mode: run git gc on the host first, so the agent cannot touch unpacked objects")
	root.Flags().StringVar(&profile, "profile", "", "credential profile whose variables this session gets (see login), overriding the config's; \"\" for none")
	root.Flags().BoolVar(&replace, "replace", false, "stop a running sandbox whose config, git mode, image or binary differs (ending its sessions) and start a new one")
	root.AddCommand(
		newScaffoldCmd(cmds), newTrustCmd(cmds.trust), newBuildCmd(cmds.build),
		newStatusCmd(cmds), newStopCmd(cmds), newWorktreeCmd(cmds), newPruneCmd(cmds),
		newLoginCmd(cmds), newLogoutCmd(cmds), newProfilesCmd(cmds),
		newPID1Cmd(code), newProxyCmd(), newSessionsCmd(), newReadyCmd(code), newSessionCmd(code, cmds),
	)
	return root
}

func newScaffoldCmd(cmds commands) *cobra.Command {
	var o app.InitOptions
	cmd := &cobra.Command{
		Use:   "init [--base IMAGE] [--caches LIST]",
		Short: "Create .agent-sandbox/{config.toml,Containerfile} and trust them",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			o.DetectCaches = !cmd.Flags().Changed("caches")
			return cmds.scaffold(cmd.Context(), o, cmd.OutOrStdout())
		},
	}
	cmd.Flags().StringVar(&o.Base, "base", "", "base image, written to config.toml: "+strings.Join(config.Bases, ", ")+" (default: the global config's, else "+config.Bases[0]+")")
	cmd.Flags().StringSliceVar(&o.Caches, "caches", nil, "comma-separated cache presets, written to config.toml: go, npm, pip; --caches= for none (default: detected from go.mod, package.json, requirements.txt, pyproject.toml, ... at the project root)")
	return cmd
}

func newStatusCmd(cmds commands) *cobra.Command {
	var all bool
	cmd := &cobra.Command{
		Use:   "status [--all]",
		Short: "List this project's sandboxes (--all: every project's, plus volumes)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return cmds.status(cmd.Context(), all, cmd.OutOrStdout())
		},
	}
	cmd.Flags().BoolVar(&all, "all", false, "all projects, plus their volumes")
	return cmd
}

func newStopCmd(cmds commands) *cobra.Command {
	var name string
	var all bool
	cmd := &cobra.Command{
		Use:   "stop [-n NAME | --all]",
		Short: "Stop a sandbox of this project now (--all: every sandbox of this project)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return cmds.stop(cmd.Context(), name, all, cmd.OutOrStdout())
		},
	}
	cmd.Flags().StringVarP(&name, "name", "n", "default", "sandbox name")
	cmd.Flags().BoolVar(&all, "all", false, "every sandbox of this project")
	cmd.MarkFlagsMutuallyExclusive("name", "all")
	return cmd
}

func newWorktreeCmd(cmds commands) *cobra.Command {
	wt := &cobra.Command{
		Use:   "worktree",
		Short: "Manage the git worktrees of worktree-mode sandboxes",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return cmd.Help()
		},
	}
	list := &cobra.Command{
		Use:   "list",
		Short: "List worktrees: name, branch, commits ahead of HEAD, dirty, running",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return cmds.worktreeList(cmd.Context(), cmd.OutOrStdout())
		},
	}
	var force, deleteBranch bool
	rm := &cobra.Command{
		Use:   "rm NAME [--force] [--delete-branch]",
		Short: "Remove a worktree; refuses while it runs or is dirty, unless --force",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return cmds.worktreeRm(cmd.Context(), args[0], force, deleteBranch, cmd.OutOrStdout())
		},
	}
	rm.Flags().BoolVar(&force, "force", false, "stop a running sandbox and discard uncommitted changes")
	rm.Flags().BoolVar(&deleteBranch, "delete-branch", false, "also delete branch asb/NAME")
	wt.AddCommand(list, rm)
	return wt
}

func newPruneCmd(cmds commands) *cobra.Command {
	var o app.PruneOptions
	var orphaned, allProjects bool
	cmd := &cobra.Command{
		Use:   "prune {containers|volumes|images|state|all}... [--orphaned | --all-projects] [--base] [--force] [--dry-run] [-y]",
		Short: "Remove this project's containers, volumes, images or state (--orphaned: of deleted projects; --all-projects: of all)",
		Long: `Remove what agent-sandbox leaves behind, for this project by default.

  containers  sandbox containers; running ones only with --force, which ends their sessions
  volumes     home and cache volumes; the home volume holds the agents' settings and history
  images      project images; base images, which all projects share, only with --base
  state       trust approvals (asked again next time) and post-session scan findings
  all         all of the above

--orphaned selects projects whose directory no longer exists (a directory on an
unmounted drive counts as gone); --all-projects selects every project.

prune lists what it will remove and asks first. Nothing a container still uses is
removed, nor anything without agent-sandbox's labels, nor worktrees.`,
		ValidArgs: []string{"containers", "volumes", "images", "state", "all"},
		Args:      cobra.OnlyValidArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 {
				return cmd.Help()
			}
			for _, a := range args {
				switch a {
				case "containers":
					o.Containers = true
				case "volumes":
					o.Volumes = true
				case "images":
					o.Images = true
				case "state":
					o.State = true
				case "all":
					o.Kinds = prune.Kinds{Containers: true, Volumes: true, Images: true, State: true}
				}
			}
			switch {
			case orphaned:
				o.Scope = prune.ScopeOrphaned
			case allProjects:
				o.Scope = prune.ScopeAll
			}
			return cmds.prune(cmd.Context(), o, cmd.OutOrStdout())
		},
	}
	cmd.Flags().BoolVar(&orphaned, "orphaned", false, "projects whose directory no longer exists")
	cmd.Flags().BoolVar(&allProjects, "all-projects", false, "every project")
	cmd.MarkFlagsMutuallyExclusive("orphaned", "all-projects")
	cmd.Flags().BoolVar(&o.Base, "base", false, "with images: also the base images, which all projects share (rebuilt on next use)")
	cmd.Flags().BoolVar(&o.Force, "force", false, "also stop and remove running sandboxes, ending their sessions")
	cmd.Flags().BoolVar(&o.DryRun, "dry-run", false, "only list what would be removed")
	cmd.Flags().BoolVarP(&o.Yes, "yes", "y", false, "do not ask before removing")
	return cmd
}

// newPID1Cmd is the container's PID 1 (spec 4.2). Hidden: users never run it.
// Its flags are parsed by initd.MainArgs, not cobra, so every argument error
// is _init output, including the exit marker on the vmnet profile.
func newPID1Cmd(code *int) *cobra.Command {
	return &cobra.Command{
		Use:                "_init [flags]",
		Hidden:             true,
		DisableFlagParsing: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			*code = initd.MainArgs(args, cmd.ErrOrStderr())
			return nil
		},
	}
}

// newSessionCmd is the engine's session shim (spec 4.3). It sets
// no_new_privs and verifies the uid/gid/capability state, then execs CMD.
// Hidden: the Apple container engine starts every session through it.
func newSessionCmd(code *int, cmds commands) *cobra.Command {
	var uid, gid int
	session := cmds.session
	if session == nil {
		session = initd.SessionMain
	}
	cmd := &cobra.Command{
		Use:    "_session --uid UID --gid GID -- CMD ARGS...",
		Hidden: true,
		Args: func(cmd *cobra.Command, args []string) error {
			if cmd.ArgsLenAtDash() != 0 {
				return errors.New("the command must follow --")
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			*code = session(uid, gid, args, cmd.ErrOrStderr())
			return nil
		},
	}
	cmd.Flags().IntVar(&uid, "uid", 0, "requested session uid to verify")
	cmd.Flags().IntVar(&gid, "gid", 0, "requested session gid to verify")
	return cmd
}

// newSessionsCmd prints the sandbox's session count. Hidden: the Apple
// container engine runs it inside the guest because the CLI has no top.
func newSessionsCmd() *cobra.Command {
	return &cobra.Command{
		Use:    "_sessions",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if code := initd.SessionsMain("/proc", cmd.OutOrStdout()); code != 0 {
				return errors.New("counting sessions")
			}
			return nil
		},
	}
}

// newReadyCmd is the wrapper's readiness probe (spec 4.2): exit 0 once
// _init's ready file is non-empty. Hidden: the engines run it in the guest as
// nobody by the staged binary's absolute path.
func newReadyCmd(code *int) *cobra.Command {
	return &cobra.Command{
		Use:    "_ready",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			*code = initd.ReadyMain(initd.ReadyFile, cmd.ErrOrStderr())
			return nil
		},
	}
}

// newProxyCmd is the allowlist proxy (spec 4.4), started by _init as its
// own uid. Hidden: users never run it.
func newProxyCmd() *cobra.Command {
	var listen string
	var domains, cidrs []string
	cmd := &cobra.Command{
		Use:    "_proxy",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if os.Getuid() == 0 {
				return errors.New("_proxy must not run as root")
			}
			p := proxy.Policy{Domains: domains}
			for _, c := range cidrs {
				prefix, err := config.ParseCIDR(c)
				if err != nil {
					return err
				}
				p.CIDRs = append(p.CIDRs, prefix)
			}
			return proxy.ListenAndServe(listen, proxy.New(p, cmd.ErrOrStderr()))
		},
	}
	cmd.Flags().StringVar(&listen, "listen", initd.ProxyAddr, "listen address")
	cmd.Flags().StringArrayVar(&domains, "allow-domain", nil, "allowed host: exact, or *.suffix")
	cmd.Flags().StringArrayVar(&cidrs, "allow-cidr", nil, "allowed IP literal range")
	return cmd
}

func newLoginCmd(cmds commands) *cobra.Command {
	var preset string
	var yes bool
	cmd := &cobra.Command{
		Use:   "login [PROFILE] [--preset " + strings.Join(credstore.PresetNames(), "|") + "] [--yes]",
		Short: "Store a credential profile (KEY=VALUE variables for sessions) in the keychain",
		Long: "Store a credential profile in the host keychain: variables a session gets with --profile or the\n" +
			"profile config key. If stdin is a terminal it prompts, without echoing values; otherwise it reads KEY=VALUE\n" +
			"lines from stdin. A PROFILE named like a preset (" + strings.Join(credstore.PresetNames(), ", ") + ") prompts for that\n" +
			"agent's variables; PROFILE defaults to the preset's name. Replacing an existing profile asks first;\n" +
			"without a terminal it needs --yes.",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			o := app.LoginOptions{Preset: preset, Yes: yes}
			if len(args) == 1 {
				o.Name = args[0]
			}
			return cmds.login(cmd.Context(), o, cmd.OutOrStdout())
		},
	}
	cmd.Flags().StringVar(&preset, "preset", "", "prompt for an agent's variables: "+strings.Join(credstore.PresetNames(), ", "))
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "replace an existing profile without asking")
	return cmd
}

func newLogoutCmd(cmds commands) *cobra.Command {
	return &cobra.Command{
		Use:   "logout PROFILE",
		Short: "Remove a credential profile from the keychain",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return cmds.logout(cmd.Context(), args[0], cmd.OutOrStdout())
		},
	}
}

func newProfilesCmd(cmds commands) *cobra.Command {
	return &cobra.Command{
		Use:   "profiles",
		Short: "List the credential profiles and their variable names (never values)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return cmds.profiles(cmd.Context(), cmd.OutOrStdout())
		},
	}
}

func newTrustCmd(trustFn func(context.Context) error) *cobra.Command {
	return &cobra.Command{
		Use:   "trust",
		Short: "Review .agent-sandbox/ against the last approved version and approve it",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return trustFn(cmd.Context())
		},
	}
}

func newBuildCmd(buildFn func(context.Context, image.BuildOptions) error) *cobra.Command {
	var opts image.BuildOptions
	cmd := &cobra.Command{
		Use:   "build [--no-cache] [--pull]",
		Short: "Force a build of the base image and the project image",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return buildFn(cmd.Context(), opts)
		},
	}
	cmd.Flags().BoolVar(&opts.NoCache, "no-cache", false, "build without the layer cache")
	cmd.Flags().BoolVar(&opts.Pull, "pull", false, "refresh the distribution image and the agent versions (implies --no-cache)")
	return cmd
}
