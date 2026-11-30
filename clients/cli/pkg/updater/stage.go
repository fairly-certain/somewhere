package updater

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

// Files the host updater keeps beside the installed releases, under InstallRoot. forged's
// updates View reads staged.json and update-state.json; pending-privileged.json is for
// forge update finalize-privileged.
const (
	StagedFilename            = "staged.json"
	UpdateStateFilename       = "update-state.json"
	PendingPrivilegedFilename = "pending-privileged.json"

	// PrivilegedFinalizeHint is the command that installs a changed root-owned helper.
	PrivilegedFinalizeHint = "sudo somewhere update finalize-privileged"

	// The states update-state.json reports while the updater is busy or after it was.
	StateStaged          = "staged"
	StateWaitingForDrain = "waiting_for_drain"
	StateApplying        = "applying"
	StateRolledBack      = "rolled_back"
	StateError           = "error"

	// DefaultDrainTimeout and DefaultDrainPoll bound --wait-for-drain.
	DefaultDrainTimeout = 5 * time.Minute
	DefaultDrainPoll    = 2 * time.Second

	stateSchemaVersion  = 1
	reasonDaemonPinned  = "SW_DAEMON_BUILD_PINNED"
	reasonDrainTimeout  = "SW_UPDATE_DRAIN_TIMEOUT"
	linuxMachinedTarget = "/usr/local/sbin/sw-machined"
	darwinHelperTarget  = "/usr/local/libexec/sw-vpn/sw-vpn-helper"
)

// StagedRelease is staged.json: the verified release committed under releases/ that is not
// the current one.
type StagedRelease struct {
	SchemaVersion  int    `json:"schema_version" yaml:"schema_version"`
	Version        string `json:"version" yaml:"version"`
	Channel        string `json:"channel" yaml:"channel"`
	Path           string `json:"path" yaml:"path"`
	ManifestDigest string `json:"manifest_digest" yaml:"manifest_digest"`
	StagedAt       string `json:"staged_at" yaml:"staged_at"`
}

// UpdateState is update-state.json: where the host updater's last run stands.
type UpdateState struct {
	SchemaVersion    int               `json:"schema_version" yaml:"schema_version"`
	State            string            `json:"state" yaml:"state"`
	AvailableVersion string            `json:"available_version,omitempty" yaml:"available_version,omitempty"`
	ManifestDigest   string            `json:"manifest_digest,omitempty" yaml:"manifest_digest,omitempty"`
	PinnedOperations []string          `json:"pinned_operations,omitempty" yaml:"pinned_operations,omitempty"`
	Error            *UpdateStateError `json:"error,omitempty" yaml:"error,omitempty"`
	UpdatedAt        string            `json:"updated_at" yaml:"updated_at"`
}

// UpdateStateError is the reason and message of an error or rolled_back state.
type UpdateStateError struct {
	Reason  string `json:"reason" yaml:"reason"`
	Message string `json:"message" yaml:"message"`
}

// PendingPrivileged is pending-privileged.json: root-owned helpers whose staged binary
// differs from the installed one.
type PendingPrivileged struct {
	SchemaVersion  int                          `json:"schema_version" yaml:"schema_version"`
	Version        string                       `json:"version" yaml:"version"`
	ReleaseDir     string                       `json:"release_dir" yaml:"release_dir"`
	ManifestDigest string                       `json:"manifest_digest" yaml:"manifest_digest"`
	Components     []PendingPrivilegedComponent `json:"components" yaml:"components"`
}

// PendingPrivilegedComponent is one helper to install: where its new binary is, where it
// goes and the digests of both the new and the installed one.
type PendingPrivilegedComponent struct {
	Name            string `json:"name" yaml:"name"`
	StagedPath      string `json:"staged_path" yaml:"staged_path"`
	Target          string `json:"target" yaml:"target"`
	StagedSHA256    string `json:"staged_sha256" yaml:"staged_sha256"`
	InstalledSHA256 string `json:"installed_sha256" yaml:"installed_sha256"`
}

// IdleChecker reports whether the host is busy with something an update must not
// interrupt, such as an interactive session or a VPN sign-in waiting for a code, and why.
type IdleChecker func(context.Context) (busy bool, reason string, err error)

// defaultIdleChecker treats a terminal attached to this command as an interactive session.
func defaultIdleChecker(context.Context) (bool, string, error) {
	info, err := os.Stdin.Stat()
	if err == nil && info.Mode()&os.ModeCharDevice != 0 {
		return true, "an interactive terminal session is attached", nil
	}
	return false, "", nil
}

func (m *Manager) drainTimeout() time.Duration {
	if m.DrainTimeout > 0 {
		return m.DrainTimeout
	}
	return DefaultDrainTimeout
}

func (m *Manager) drainPoll() time.Duration {
	if m.DrainPoll > 0 {
		return m.DrainPoll
	}
	return DefaultDrainPoll
}

func (m *Manager) stagedPath() string { return filepath.Join(m.installRoot(), StagedFilename) }
func (m *Manager) updateStatePath() string {
	return filepath.Join(m.installRoot(), UpdateStateFilename)
}
func (m *Manager) pendingPrivilegedPath() string {
	return filepath.Join(m.installRoot(), PendingPrivilegedFilename)
}

func (m *Manager) writeJSON(path string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.Write(path, append(data, '\n'), 0o644, 0o755)
}

func (m *Manager) writeStaged(in transactionInput, releaseDir string) error {
	err := m.writeJSON(m.stagedPath(), StagedRelease{
		SchemaVersion: stateSchemaVersion, Version: in.releaseVersion, Channel: in.manifest.Channel,
		Path: releaseDir, ManifestDigest: in.manifestDigest, StagedAt: m.clock().Now().UTC().Format(time.RFC3339),
	})
	if err != nil {
		return clierror.New("SW_UPDATE_INSTALL_FAILED", "cannot record the staged release").WithCause(err)
	}
	return nil
}

// recordState writes update-state.json for the release in; a failure to record never
// fails the update it describes.
func (m *Manager) recordState(in transactionInput, state string, pinned []string, reason *UpdateStateError) {
	_ = m.writeJSON(m.updateStatePath(), UpdateState{
		SchemaVersion: stateSchemaVersion, State: state, AvailableVersion: in.releaseVersion,
		ManifestDigest: in.manifestDigest, PinnedOperations: pinned, Error: reason,
		UpdatedAt: m.clock().Now().UTC().Format(time.RFC3339),
	})
}

// clearStaged removes staged.json and update-state.json once a release is the current one.
func (m *Manager) clearStaged() {
	_ = os.Remove(m.stagedPath())
	_ = os.Remove(m.updateStatePath())
}

func pinnedFailure(err error) (*clierror.Error, bool) {
	var coded *clierror.Error
	if errors.As(err, &coded) && coded.Code == reasonDaemonPinned {
		return coded, true
	}
	return nil, false
}

// drainStore runs the staged forged's --check-store until no Operation pins the running
// build, or DrainTimeout passes, on the injectable Clock. The first refusal emits the
// host.upgrade.blocked_pinned evidence; the polls that follow stay quiet.
func (m *Manager) drainStore(ctx context.Context, in transactionInput, check func(quiet bool) error) (waited bool, err error) {
	clk := m.clock()
	deadline := clk.Now().Add(m.drainTimeout())
	for quiet := false; ; quiet = true {
		err = check(quiet)
		coded, pinned := pinnedFailure(err)
		if !pinned {
			return waited, err
		}
		if !in.waitForDrain {
			return waited, err
		}
		waited = true
		m.recordState(in, StateWaitingForDrain, extractPinnedOperations(coded.Message), nil)
		if !clk.Now().Before(deadline) {
			m.recordState(in, StateError, extractPinnedOperations(coded.Message), &UpdateStateError{
				Reason: reasonDrainTimeout, Message: fmt.Sprintf("Operations still pinned the running build after %s", m.drainTimeout()),
			})
			return waited, clierror.New(reasonDrainTimeout, fmt.Sprintf("Operations still pin the running forged build after %s", m.drainTimeout())).
				WithHint("The release stays staged. Run forge update --wait-for-drain again once they finish, or abandon them (forge generations; forge operation abandon).").WithCause(err)
		}
		select {
		case <-ctx.Done():
			return waited, clierror.New(reasonDrainTimeout, "waiting for Operations to drain was cancelled").WithCause(ctx.Err())
		case <-clk.After(m.drainPoll()):
		}
	}
}

// idleGate returns a reason when the update must be deferred because the host is busy.
func (m *Manager) idleGate(ctx context.Context) (string, error) {
	check := m.Idle
	if check == nil {
		check = defaultIdleChecker
	}
	busy, reason, err := check(ctx)
	if err != nil {
		return "", clierror.New("SW_UPDATE_IDLE_CHECK_FAILED", "cannot tell whether the host is idle").WithCause(err)
	}
	if !busy {
		return "", nil
	}
	if reason == "" {
		reason = "the host is busy"
	}
	return reason, nil
}

// privilegedTarget is where the root-owned helper of the host platform is installed, empty
// when this host has none.
func (m *Manager) privilegedTarget(component string) string {
	if m.PrivilegedTargets != nil {
		return m.PrivilegedTargets[component]
	}
	switch {
	case m.HostOS == "linux" && component == "sw-machined":
		return linuxMachinedTarget
	case m.HostOS == "darwin" && component == "sw-vpn-helper":
		return darwinHelperTarget
	}
	return ""
}

// checkPrivileged compares each privileged component of the staged release with the
// installed helper. An unchanged helper, or one this host never installed, is skipped
// silently; a changed one is recorded in pending-privileged.json and reported. A stale
// pending file is removed when nothing differs any more.
func (m *Manager) checkPrivileged(releaseDir string, in transactionInput) (bool, error) {
	var pending []PendingPrivilegedComponent
	plat := in.manifest.Platforms[m.platform()]
	names := make([]string, 0, len(plat.Components))
	for name, comp := range plat.Components {
		if comp.Privileged {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	for _, name := range names {
		target := m.privilegedTarget(name)
		if target == "" {
			continue
		}
		installed, _, err := fileSHA256AndSize(target)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return false, clierror.New("SW_UPDATE_PRIVILEGED_FAILED", fmt.Sprintf("cannot hash the installed %s at %s", name, target)).WithCause(err)
		}
		staged := plat.Components[name].BinarySHA256
		if installed == staged {
			continue
		}
		pending = append(pending, PendingPrivilegedComponent{
			Name: name, StagedPath: filepath.Join(releaseDir, m.platform(), name), Target: target,
			StagedSHA256: staged, InstalledSHA256: installed,
		})
	}
	if len(pending) == 0 {
		if err := os.Remove(m.pendingPrivilegedPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
			return false, clierror.New("SW_UPDATE_PRIVILEGED_FAILED", "cannot clear the stale pending privileged update").WithCause(err)
		}
		return false, nil
	}
	err := m.writeJSON(m.pendingPrivilegedPath(), PendingPrivileged{
		SchemaVersion: stateSchemaVersion, Version: in.releaseVersion, ReleaseDir: releaseDir,
		ManifestDigest: in.manifestDigest, Components: pending,
	})
	if err != nil {
		return false, clierror.New("SW_UPDATE_PRIVILEGED_FAILED", "cannot record the pending privileged update").WithCause(err)
	}
	return true, nil
}

// withPrivileged adds the privileged-helper outcome to a result.
func (m *Manager) withPrivileged(result Result, releaseDir string, in transactionInput) (Result, error) {
	pending, err := m.checkPrivileged(releaseDir, in)
	if err != nil {
		return Result{}, err
	}
	if pending {
		result.PendingPrivileged = true
		result.PrivilegedHint = PrivilegedFinalizeHint
	}
	return result, nil
}

// FinalizePrivileged installs the changed root-owned helpers pending-privileged.json names
// from the current release: it checks each against current/release-manifest.json,
// replaces the installed helper atomically, reloads its service and clears the pending file.
// It must run as the user that owns the targets, as root.
func (m *Manager) FinalizePrivileged(ctx context.Context) (Result, error) {
	if err := m.validateHost(); err != nil {
		return Result{}, err
	}
	raw, err := os.ReadFile(filepath.Clean(m.pendingPrivilegedPath())) // #nosec G304 -- derived from HomeDir.
	if errors.Is(err, os.ErrNotExist) {
		return Result{}, clierror.New("SW_UPDATE_PRIVILEGED_NONE", "no privileged helper update is pending")
	}
	if err != nil {
		return Result{}, clierror.New("SW_UPDATE_PRIVILEGED_FAILED", "cannot read the pending privileged update").WithCause(err)
	}
	var pending PendingPrivileged
	if err := json.Unmarshal(raw, &pending); err != nil {
		return Result{}, clierror.New("SW_UPDATE_PRIVILEGED_FAILED", "the pending privileged update does not read").WithCause(err)
	}
	root := m.installRoot()
	currentDir, err := filepath.EvalSymlinks(currentLink(root))
	if err != nil {
		return Result{}, clierror.New("SW_UPDATE_PRIVILEGED_FAILED", "no release is current").WithCause(err)
	}
	pendingDir, pendingErr := filepath.EvalSymlinks(pending.ReleaseDir)
	if pendingErr != nil || filepath.Clean(pendingDir) != filepath.Clean(currentDir) {
		return Result{}, clierror.New("SW_UPDATE_PRIVILEGED_STALE", fmt.Sprintf("the pending helpers belong to %s, which is not the current release", pending.Version)).
			WithHint("Apply the staged release with forge update, then run " + PrivilegedFinalizeHint + ".")
	}
	manifestRaw, err := os.ReadFile(filepath.Clean(filepath.Join(currentDir, ManifestFilename))) // #nosec G304 -- the current release.
	if err != nil {
		return Result{}, clierror.New("SW_UPDATE_PRIVILEGED_FAILED", "cannot read current/release-manifest.json").WithCause(err)
	}
	manifest, _, _, _, err := ParseReleaseManifest(manifestRaw)
	if err != nil {
		return Result{}, err
	}
	plat := manifest.Platforms[m.platform()]

	type install struct {
		item PendingPrivilegedComponent
		data []byte
	}
	var installs []install
	for _, item := range pending.Components {
		comp, ok := plat.Components[item.Name]
		if !ok || !comp.Privileged || item.Target == "" || item.Target != m.privilegedTarget(item.Name) {
			return Result{}, clierror.New("SW_UPDATE_PRIVILEGED_FAILED", fmt.Sprintf("%s is not a privileged component of the current release for this host", item.Name))
		}
		source := filepath.Join(currentDir, m.platform(), item.Name)
		data, err := os.ReadFile(filepath.Clean(source)) // #nosec G304 -- inside the current release.
		if err != nil {
			return Result{}, clierror.New("SW_UPDATE_PRIVILEGED_FAILED", fmt.Sprintf("cannot read the staged %s", item.Name)).WithCause(err)
		}
		if sha256BytesHex(data) != comp.BinarySHA256 || int64(len(data)) != comp.Size || item.StagedSHA256 != comp.BinarySHA256 {
			return Result{}, clierror.New("SW_UPDATE_CHECKSUM_MISMATCH", fmt.Sprintf("the staged %s does not match current/release-manifest.json; nothing was installed", item.Name))
		}
		installs = append(installs, install{item: item, data: data})
	}
	for _, step := range installs {
		if err := atomicfile.Write(step.item.Target, step.data, 0o755, 0o755); err != nil {
			return Result{}, clierror.New("SW_UPDATE_PRIVILEGED_FAILED", fmt.Sprintf("cannot install %s at %s", step.item.Name, step.item.Target)).WithCause(err)
		}
		if err := m.reloadPrivileged(ctx, step.item.Name); err != nil {
			return Result{}, clierror.New("SW_UPDATE_PRIVILEGED_FAILED", fmt.Sprintf("%s was installed but its service did not reload", step.item.Name)).WithCause(err)
		}
	}
	if err := os.Remove(m.pendingPrivilegedPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return Result{}, clierror.New("SW_UPDATE_PRIVILEGED_FAILED", "cannot clear the pending privileged update").WithCause(err)
	}
	return Result{Version: manifest.Version, ActivePath: m.activePath(), ReleaseDir: currentDir, ManifestDigest: pending.ManifestDigest}, nil
}

func (m *Manager) reloadPrivileged(ctx context.Context, component string) error {
	if m.ReloadPrivileged != nil {
		return m.ReloadPrivileged(ctx, component)
	}
	if m.Runner == nil || m.HostOS != "linux" || component != "sw-machined" {
		return nil
	}
	_, err := m.Runner.Run(ctx, runner.Command{Name: "systemctl", Args: []string{"try-restart", "sw-machined.service"}})
	return err
}
