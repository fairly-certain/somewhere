package updater

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/version"
)

const (
	// StateCurrent marks update-state.json when the updater is idle and healthy,
	// preserving monotonic min_release_epoch floors across upgrades.
	StateCurrent = "current"

	reasonRollbackBlocked = "SW_UPDATE_ROLLBACK_BLOCKED"
	reasonStateUnreadable = "SW_UPDATE_STATE_UNREADABLE"
)

// RollbackOptions configures rollback execution.
type RollbackOptions struct {
	AllowDowngrade bool `json:"allow_downgrade,omitempty" yaml:"allow_downgrade,omitempty"`
}

func isSignedRemoteChannel(channel string) bool {
	switch strings.TrimSpace(channel) {
	case ChannelStable, ChannelBeta, ChannelCanary:
		return true
	default:
		return false
	}
}

// manifestReleaseEpoch derives a release's monotonic epoch in Unix seconds from
// manifest.BuildDate (RFC3339). An empty BuildDate (legacy synthetic fixtures) yields 0.
func manifestReleaseEpoch(manifest ReleaseManifest) (int64, error) {
	raw := strings.TrimSpace(manifest.BuildDate)
	if raw == "" {
		return 0, nil
	}
	ts, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return 0, clierror.New(
			"SW_UPDATE_MANIFEST_INVALID",
			fmt.Sprintf("release manifest build_date %q is not valid RFC3339", manifest.BuildDate),
		).WithCause(err)
	}
	secs := ts.Unix()
	if secs <= 0 {
		return 0, nil
	}
	return secs, nil
}

func cloneMinReleaseEpoch(src map[string]int64) map[string]int64 {
	if len(src) == 0 {
		return nil
	}
	dst := make(map[string]int64, len(src))
	maps.Copy(dst, src)
	return dst
}

// readUpdateStateForFloor reads update-state.json strictly (refusing symlinks,
// non-regular files, oversized files, and corrupt JSON).
func (m *Manager) readUpdateStateForFloor() (UpdateState, bool, error) {
	raw, err := readBoundedRegularFile(m.HomeDir, m.updateStatePath(), MaxStateFileBytes)
	if errors.Is(err, os.ErrNotExist) {
		return UpdateState{}, false, nil
	}
	if err != nil {
		return UpdateState{}, false, clierror.New(
			reasonStateUnreadable,
			fmt.Sprintf("cannot read %s", m.updateStatePath()),
		).WithCause(err)
	}
	var state UpdateState
	if err := json.Unmarshal(raw, &state); err != nil {
		return UpdateState{}, false, clierror.New(
			reasonStateUnreadable,
			fmt.Sprintf("cannot parse %s", m.updateStatePath()),
		).WithCause(err)
	}
	return state, true, nil
}

// checkAntiRollback enforces the monotonic per-channel release epoch floor (and
// same-epoch semver monotonicity) recorded in update-state.json before staging or
// activating a signed non-local release.
func (m *Manager) checkAntiRollback(manifest ReleaseManifest, allowDowngrade bool) error {
	return m.checkAntiRollbackPolicy(manifest, allowDowngrade, true)
}

// checkAntiRollbackFloor enforces the monotonic per-channel release epoch floor for
// explicit rollbacks without blocking rollbacks to an adjacent release sharing the
// exact same build_date epoch.
func (m *Manager) checkAntiRollbackFloor(manifest ReleaseManifest, allowDowngrade bool) error {
	return m.checkAntiRollbackPolicy(manifest, allowDowngrade, false)
}

// checkLegacyRollbackFloor prevents a legacy versions/<ver>/... target (which has no
// release-manifest.json) from bypassing an active per-channel min_release_epoch floor
// unless allowDowngrade is explicitly true.
func (m *Manager) checkLegacyRollbackFloor(ver string, allowDowngrade bool) error {
	channel := version.ChannelOf(ver)
	if !isSignedRemoteChannel(channel) {
		return nil
	}
	state, exists, err := m.readUpdateStateForFloor()
	if err != nil {
		return err
	}
	if !exists {
		return nil
	}
	floor := state.MinReleaseEpoch[channel]
	if floor <= 0 || allowDowngrade {
		return nil
	}
	return clierror.New(
		reasonRollbackBlocked,
		fmt.Sprintf("refusing rollback to legacy target %s on channel %s without a signed manifest while floor %d is active", ver, channel, floor),
	).WithHint("Re-run with --allow-downgrade (or sw admin rollback --allow-downgrade) to intentionally downgrade below the recorded floor")
}

func (m *Manager) checkAntiRollbackPolicy(manifest ReleaseManifest, allowDowngrade, checkSameEpochSemver bool) error {
	if !isSignedRemoteChannel(manifest.Channel) {
		return nil
	}
	epoch, err := manifestReleaseEpoch(manifest)
	if err != nil {
		return err
	}
	state, exists, err := m.readUpdateStateForFloor()
	if err != nil {
		return err
	}
	if !exists {
		return nil
	}
	floor := state.MinReleaseEpoch[manifest.Channel]
	if floor <= 0 || allowDowngrade {
		return nil
	}
	if epoch < floor {
		return clierror.New(
			reasonRollbackBlocked,
			fmt.Sprintf("refusing downgrade to %s on channel %s (epoch %d < recorded floor %d)", manifest.Version, manifest.Channel, epoch, floor),
		).WithHint("Re-run with --allow-downgrade (or sw admin rollback --allow-downgrade) to intentionally downgrade below the recorded floor")
	}
	if checkSameEpochSemver && epoch == floor && state.State == StateCurrent {
		current := m.currentInstalledVersion()
		if current != "" && version.ChannelOf(current) == manifest.Channel {
			if cmp, ok := version.CompareVersions(manifest.Version, current); ok && cmp < 0 {
				return clierror.New(
					reasonRollbackBlocked,
					fmt.Sprintf("refusing downgrade from %s to %s on channel %s (same epoch %d)", current, manifest.Version, manifest.Channel, floor),
				).WithHint("Re-run with --allow-downgrade (or sw admin rollback --allow-downgrade) to intentionally downgrade below the recorded floor")
			}
		}
	}
	return nil
}

// readUpdateStateFloors reads any recorded min_release_epoch map from update-state.json.
// os.ErrNotExist returns (nil, nil); any real I/O, symlink, non-regular, oversized, or
// corrupt JSON error fails closed and is returned to the caller.
func (m *Manager) readUpdateStateFloors() (map[string]int64, error) {
	state, exists, err := m.readUpdateStateForFloor()
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, nil
	}
	return cloneMinReleaseEpoch(state.MinReleaseEpoch), nil
}

func (m *Manager) writeUpdateState(state UpdateState) error {
	path := m.updateStatePath()
	if err := validateNoSymlinkAncestors(m.HomeDir, path); err != nil {
		return clierror.New(reasonStateUnreadable, fmt.Sprintf("cannot write %s", path)).WithCause(err)
	}
	if err := m.writeJSON(path, state); err != nil {
		return clierror.New("SW_UPDATE_INSTALL_FAILED", fmt.Sprintf("cannot write %s", path)).WithCause(err)
	}
	return nil
}

func (m *Manager) computeUpdatedFloors(manifest ReleaseManifest, allowDowngrade bool) (map[string]int64, error) {
	floors, err := m.readUpdateStateFloors()
	if err != nil {
		return nil, err
	}
	if isSignedRemoteChannel(manifest.Channel) {
		epoch, err := manifestReleaseEpoch(manifest)
		if err != nil {
			return nil, err
		}
		if epoch > 0 {
			if floors == nil {
				floors = make(map[string]int64, 1)
			}
			if allowDowngrade || epoch > floors[manifest.Channel] {
				floors[manifest.Channel] = epoch
			}
		}
	}
	return floors, nil
}

// advanceAndPersistFloor advances and persists min_release_epoch[channel] in
// update-state.json (with state="current") without removing staged.json.
// Used by reconcileActivationMetadata so sibling/bundle failures after current/
// flip and swd health gate still persist the activated release's floor.
func (m *Manager) advanceAndPersistFloor(manifest ReleaseManifest, allowDowngrade bool) error {
	floors, err := m.computeUpdatedFloors(manifest, allowDowngrade)
	if err != nil {
		return err
	}
	if len(floors) == 0 {
		return nil
	}
	return m.writeUpdateState(UpdateState{
		SchemaVersion:    stateSchemaVersion,
		State:            StateCurrent,
		AvailableVersion: manifest.Version,
		MinReleaseEpoch:  floors,
		UpdatedAt:        m.clock().Now().UTC().Format(time.RFC3339),
	})
}

// clearStagedAndUpdateFloor persists updated per-channel min_release_epoch floors in
// update-state.json (with state="current") and removes staged.json.
// When no floor exists after the update, update-state.json is removed.
func (m *Manager) clearStagedAndUpdateFloor(manifest ReleaseManifest, allowDowngrade bool) error {
	floors, err := m.computeUpdatedFloors(manifest, allowDowngrade)
	if err != nil {
		return err
	}
	if len(floors) == 0 {
		if err := os.Remove(m.updateStatePath()); err != nil && !errors.Is(err, os.ErrNotExist) {
			return clierror.New("SW_UPDATE_INSTALL_FAILED", fmt.Sprintf("cannot remove %s", m.updateStatePath())).WithCause(err)
		}
	} else {
		if err := m.writeUpdateState(UpdateState{
			SchemaVersion:    stateSchemaVersion,
			State:            StateCurrent,
			AvailableVersion: manifest.Version,
			MinReleaseEpoch:  floors,
			UpdatedAt:        m.clock().Now().UTC().Format(time.RFC3339),
		}); err != nil {
			return err
		}
	}
	if err := os.Remove(m.stagedPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return clierror.New("SW_UPDATE_INSTALL_FAILED", fmt.Sprintf("cannot remove %s", m.stagedPath())).WithCause(err)
	}
	return nil
}

func (m *Manager) currentInstalledDigest() string {
	dir, err := filepath.EvalSymlinks(currentLink(m.installRoot()))
	if err != nil {
		return ""
	}
	root := m.HomeDir
	if resolved, evalErr := filepath.EvalSymlinks(m.HomeDir); evalErr == nil {
		root = resolved
	}
	manifestPath := filepath.Join(dir, ManifestFilename)
	raw, err := readBoundedRegularFile(root, manifestPath, MaxManifestBytes)
	if err != nil {
		return ""
	}
	_, _, digest, _, err := ParseReleaseManifest(raw)
	if err != nil {
		return ""
	}
	return digest
}
