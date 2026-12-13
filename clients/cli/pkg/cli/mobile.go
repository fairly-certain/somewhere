package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/spf13/cobra"
)

const (
	mobileStateFile       = "sw-mobile-sessions.json"
	mobileHelper          = "/usr/local/bin/sw-android-emu.sh"
	mobileDefaultAPK      = "app/build/outputs/apk/debug/app-debug.apk"
	mobileDefaultProvider = "boat-android-emu"
)

type mobileEmulator struct {
	ID         string    `json:"id" yaml:"id"`
	Platform   string    `json:"platform" yaml:"platform"`
	Serial     string    `json:"serial" yaml:"serial"`
	BootID     string    `json:"boot_id" yaml:"boot_id"`
	State      string    `json:"state" yaml:"state"`
	Headless   bool      `json:"headless" yaml:"headless"`
	Controller string    `json:"controller" yaml:"controller"`
	ADBPort    int       `json:"adb_port" yaml:"adb_port"`
	StreamPort *int      `json:"stream_port" yaml:"stream_port"`
	AppPackage string    `json:"app_package" yaml:"app_package"`
	APKHash    string    `json:"apk_sha256" yaml:"apk_sha256"`
	JSRevision string    `json:"js_revision" yaml:"js_revision"`
	UpdatedAt  time.Time `json:"updated_at" yaml:"updated_at"`
}

// The machines view accepts a missing port as null. Zero is not a TCP port.
func (e mobileEmulator) MarshalJSON() ([]byte, error) {
	type fields mobileEmulator
	if e.Platform == "ios" && e.ADBPort == 0 {
		return json.Marshal(struct {
			fields
			ADBPort *int `json:"adb_port"`
		}{fields: fields(e)})
	}
	return json.Marshal(fields(e))
}

type mobileSession struct {
	Platform          string           `json:"platform" yaml:"platform"`
	IOSOwner          string           `json:"ios_owner,omitempty" yaml:"ios_owner,omitempty"`
	Target            string           `json:"target" yaml:"target"`
	Provider          string           `json:"provider" yaml:"provider"`
	RepoDir           string           `json:"repo_dir" yaml:"repo_dir"`
	Branch            string           `json:"branch,omitempty" yaml:"branch,omitempty"`
	SourceSHA         string           `json:"source_sha256,omitempty" yaml:"source_sha256,omitempty"`
	APKPath           string           `json:"apk_path" yaml:"apk_path"`
	CreatedAt         time.Time        `json:"created_at" yaml:"created_at"`
	Pending           bool             `json:"pending,omitempty" yaml:"pending,omitempty"`
	CreateIntentKey   string           `json:"create_intent_key,omitempty" yaml:"create_intent_key,omitempty"`
	CreateOperationID string           `json:"create_operation_id,omitempty" yaml:"create_operation_id,omitempty"`
	NextAction        string           `json:"next_action,omitempty" yaml:"next_action,omitempty"`
	ResourceID        string           `json:"resource_id,omitempty" yaml:"resource_id,omitempty"`
	ExternalID        string           `json:"external_id,omitempty" yaml:"external_id,omitempty"`
	Generation        int64            `json:"generation" yaml:"generation"`
	Emulators         []mobileEmulator `json:"emulators" yaml:"emulators"`
}

type mobileManifest struct {
	Worktree string          `json:"worktree_path" yaml:"worktree_path"`
	Sessions []mobileSession `json:"sessions" yaml:"sessions"`
}

type mobileResult struct {
	mobileManifest `yaml:",inline"`
	AlreadyAbsent  []string `json:"already_absent,omitempty" yaml:"already_absent,omitempty"`
	Action         string   `json:"action" yaml:"action"`
	StateFile      string   `json:"state_file" yaml:"state_file"`
	DryRun         bool     `json:"dry_run" yaml:"dry_run"`
	Refresh        bool     `json:"refresh,omitempty" yaml:"refresh,omitempty"`
	Build          bool     `json:"build,omitempty" yaml:"build,omitempty"`
	APKHash        string   `json:"apk_sha256,omitempty" yaml:"apk_sha256,omitempty"`
}

type mobileCLI struct {
	options *globalOptions
	daemon  daemonPaths
	runner  runner.Runner
}

func newMobileCommand(options *globalOptions, daemon daemonPaths, r runner.Runner) *cobra.Command {
	if r == nil {
		r = runner.ExecRunner{}
	}
	m := mobileCLI{options, daemon, r}
	cmd := &cobra.Command{Use: "mobile", Short: "Manage headless Android emulators and iOS Simulators for this worktree", Args: cobra.NoArgs, Annotations: devCommandAnnotations()}
	cmd.AddCommand(m.upCommand(), m.sessionsCommand("status"), m.sessionsCommand("down"), m.sessionsCommand("pull-apk"), m.snapshotCommand())
	m.addResilienceCommands(cmd)
	return cmd
}

var mobileName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,34}-swm-[a-f0-9]{16}-([1-9]|10)$`)
var mobileProfile = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`)

func loadMobileManifest(file, root string) (mobileManifest, error) {
	var st mobileManifest
	data, err := os.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		return mobileManifest{Worktree: root, Sessions: []mobileSession{}}, nil
	}
	if err != nil {
		return st, err
	}
	if err = json.Unmarshal(data, &st); err != nil {
		return st, err
	}
	if st.Worktree != root {
		return st, clierror.New("SW_MOBILE_BINDING", "mobile manifest belongs to a different worktree")
	}
	seen := map[string]bool{}
	for i, s := range st.Sessions {
		// Pre-platform manifests were Android-only.
		if s.Platform == "" {
			s.Platform = "android"
			st.Sessions[i] = s
		}
		provider, name := splitTargetProvider(s.Target)
		if !mobileProfile.MatchString(provider) || provider != s.Provider || !mobileName.MatchString(name) || s.Target != provider+"/"+name || seen[s.Target] || len(s.Emulators) != 1 ||
			(s.Platform != "ios" && s.Platform != "android") || s.Platform != s.Emulators[0].Platform ||
			(s.Platform == "ios" && (s.IOSOwner == "" || !validIOSBinding(s.Emulators[0]))) {
			return st, clierror.New("SW_MOBILE_BINDING", "invalid or duplicate mobile session in "+file)
		}
		seen[s.Target] = true
	}
	return st, nil
}

func (st mobileManifest) save(file string) error {
	if len(st.Sessions) == 0 {
		if err := os.Remove(file); !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.Write(file, append(data, '\n'), 0o600, 0o700)
}

func (m mobileCLI) render(cmd *cobra.Command, res mobileResult) error {
	if res.Action == "status" {
		for i, s := range res.Sessions {
			if s.Pending {
				res.Sessions[i].NextAction = "sw mobile down --target " + s.Target
			}
		}
	}
	if structured(m.options.format) {
		return encodeOutput(cmd.OutOrStdout(), m.options.format, res)
	}
	if m.options.format == output.Quiet {
		return nil
	}
	if len(res.Sessions) == 0 {
		_, err := fmt.Fprintln(cmd.OutOrStdout(), "No mobile sandboxes bound to this worktree.")
		return err
	}
	for _, s := range res.Sessions {
		if slices.Contains(res.AlreadyAbsent, s.Target) {
			if _, err := fmt.Fprintf(cmd.OutOrStdout(), "action=down target=%s already absent\n", s.Target); err != nil {
				return err
			}
			continue
		}
		e := s.Emulators[0]
		if res.Action == "status" && s.Pending {
			if _, err := fmt.Fprintf(cmd.OutOrStdout(), "action=status target=%s pending=true create_intent_key=%s create_op=%s next_action=%q\n",
				s.Target, s.CreateIntentKey, orDefault(s.CreateOperationID, "unknown"), s.NextAction); err != nil {
				return err
			}
			continue
		}
		if s.Platform == "ios" {
			if _, err := fmt.Fprintf(cmd.OutOrStdout(), "action=%s dry_run=%t target=%s platform=ios state=%s serial=%s boot_id=%s package=%s controller=%s updated_at=%s\n", res.Action, res.DryRun, s.Target, e.State, e.Serial, e.BootID, e.AppPackage, e.Controller, e.UpdatedAt.Format(time.RFC3339)); err != nil {
				return err
			}
			continue
		}
		if _, err := fmt.Fprintf(cmd.OutOrStdout(), "action=%s dry_run=%t target=%s branch=%s repo_dir=%s state=%s serial=%s boot_id=%s package=%s apk_sha256=%s controller=%s updated_at=%s\n",
			res.Action, res.DryRun, s.Target, orDefault(s.Branch, "(worktree)"), s.RepoDir, e.State, e.Serial, e.BootID, e.AppPackage, cmpOr(e.APKHash, res.APKHash), e.Controller, e.UpdatedAt.Format(time.RFC3339)); err != nil {
			return err
		}
	}
	return nil
}

func (m mobileCLI) sessionsCommand(action string) *cobra.Command {
	var target, apk, dest string
	var dry, refresh bool
	cmd := &cobra.Command{Use: action, Args: cobra.NoArgs, Annotations: devCommandAnnotations(), RunE: func(cmd *cobra.Command, _ []string) error {
		root, gitDir, _, err := resolveGitContext(cmd.Context(), m.runner)
		if err != nil {
			return err
		}
		file := filepath.Join(gitDir, mobileStateFile)
		if !dry && (action != "status" || refresh) {
			unlock, err := flockPath(file + ".lock")
			if err != nil {
				return err
			}
			defer unlock()
		}
		st, err := loadMobileManifest(file, root)
		if err != nil {
			return err
		}
		selected := slices.Clone(st.Sessions)
		if target != "" {
			selected = slices.DeleteFunc(selected, func(s mobileSession) bool { return s.Target != target })
			if len(selected) == 0 {
				return clierror.New("SW_MOBILE_UNBOUND", "target is not a mobile sandbox of this worktree: "+target)
			}
		}
		if action == "pull-apk" {
			if len(selected) != 1 {
				return clierror.New("SW_MOBILE_UNBOUND", "select one bound mobile sandbox with --target")
			}
			return m.pull(cmd, selected[0], apk, dest, dry)
		}
		res := mobileResult{Action: action, DryRun: dry, StateFile: file, Refresh: refresh && !dry, mobileManifest: mobileManifest{root, selected}}
		if !dry && (refresh || action == "down") {
			for i, s := range selected {
				if s.Platform == "android" && s.Pending && s.ResourceID == "" {
					found, err := m.reconcileCreate(cmd, &s)
					if err != nil {
						return err
					}
					selected[i] = s
					if found {
						// Pin the verified identity before attempting deletion. A
						// retry must never adopt a replacement with the same name.
						j := slices.IndexFunc(st.Sessions, func(item mobileSession) bool { return item.Target == s.Target })
						st.Sessions[j] = s
						if err := st.save(file); err != nil {
							return err
						}
					}
					if refresh {
						continue
					}
				}
				if action == "down" {
					if s.Platform == "ios" {
						stopped, err := m.runIOS(cmd, &s, "stop", false)
						if err != nil {
							return err
						}
						selected[i].Emulators = []mobileEmulator{stopped}
					} else if s.Pending && s.ResourceID == "" {
						res.AlreadyAbsent = append(res.AlreadyAbsent, s.Target)
					} else if err := m.destroy(cmd, s); err != nil {
						switch cliErrorCode(refusedAt(err)) {
						case "SW_RESOURCE_UNKNOWN", "SW_MACHINE_NOT_FOUND":
							res.AlreadyAbsent = append(res.AlreadyAbsent, s.Target)
						default:
							return err
						}
					}
					st.Sessions = slices.DeleteFunc(st.Sessions, func(item mobileSession) bool { return item.Target == s.Target })
				} else {
					emu, err := m.refreshMobile(cmd, s)
					if err != nil {
						return err
					}
					if old := s.Emulators[0].BootID; old != "" && emu.BootID != "" && old != emu.BootID {
						return clierror.New("SW_MOBILE_BINDING", s.Target+" Android boot changed, refusing to rebind")
					}
					selected[i].Emulators = []mobileEmulator{emu}
					if emu.BootID != "" {
						j := slices.IndexFunc(st.Sessions, func(item mobileSession) bool { return item.Target == s.Target })
						st.Sessions[j] = selected[i]
					}
				}
				if err := st.save(file); err != nil {
					return err
				}
			}
		}
		return m.render(cmd, res)
	}}
	cmd.Flags().StringVar(&target, "target", "", "Select a bound <instance>/<machine>")
	cmd.Flags().BoolVar(&dry, "dry-run", false, "Read the local manifest only")
	switch action {
	case "status":
		cmd.Short = "Show last recorded mobile devices and app digests"
		cmd.Flags().BoolVar(&refresh, "refresh", false, "Check machine identities and probe each guest")
	case "down":
		cmd.Short = "Stop bound iOS Simulators or destroy Android sandboxes owned by this worktree"
	case "pull-apk":
		cmd.Short = "Download a SHA-256 verified APK from a mobile sandbox"
		cmd.Flags().StringVar(&apk, "apk", "", "Guest APK path (default: session APK)")
		cmd.Flags().StringVar(&dest, "dest", "./dist/", "Local destination directory")
	}
	return cmd
}

func (m mobileCLI) pull(cmd *cobra.Command, s mobileSession, apk, dest string, dry bool) error {
	if s.Platform == "ios" {
		return clierror.New("SW_USAGE", "pull-apk requires an Android session")
	}
	src := orDefault(apk, s.APKPath)
	if !strings.HasSuffix(src, ".apk") || strings.TrimSpace(dest) == "" {
		return clierror.New("SW_USAGE", "expected an .apk path and a destination directory")
	}
	dst := filepath.Join(dest, filepath.Base(src))
	res := machineCPResult{Direction: "download", Machine: s.Target, Instance: s.Provider, Source: src, Destination: dst}
	if !dry {
		if err := m.checkBinding(cmd, s); err != nil {
			return err
		}
		access, err := m.daemon.open(cmd)
		if err != nil {
			return err
		}
		res.Bytes, res.SHA256, err = pullFileViaDaemonExec(cmd.Context(), access, localHostName(m.options.config), s.Target, src, dst, 0)
		if err != nil {
			return err
		}
	}
	if structured(m.options.format) {
		return encodeOutput(cmd.OutOrStdout(), m.options.format, struct {
			machineCPResult `yaml:",inline"`
			DryRun          bool `json:"dry_run" yaml:"dry_run"`
		}{res, dry})
	}
	if m.options.format == output.Quiet {
		return nil
	}
	_, err := fmt.Fprintf(cmd.OutOrStdout(), "dry_run=%t %s:%s -> %s sha256=%s\n", dry, s.Target, src, dst, res.SHA256)
	return err
}
