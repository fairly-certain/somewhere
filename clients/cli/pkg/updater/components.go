package updater

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/version"
)

const (
	// ComponentReceiptSchemaVersion is the schema version written to component receipts.
	ComponentReceiptSchemaVersion = 1

	VersionStateOK             = "ok"
	VersionStateDevOverride    = "dev_override"
	VersionStateRestartPending = "restart_pending"
	VersionStatePathShadow     = "path_shadow"
	VersionStateError          = "error"
)

var (
	unmanagedCompanionBinaries = []string{"plugged-in-agent", "io-fabric"}
	pathShadowCheckNames       = []string{"sw", "somewhere", "swd", "plugged-in-agent", "io-fabric"}
	runningBinaryTargets       = map[string]struct{}{
		"swd":                {},
		"sw-artifact-cache":  {},
		"somewhere-desktop":  {},
		"plugged-in-desktop": {},
		"plugged-in-agent":   {},
		"io-fabric":          {},
	}
)

// ComponentReceipt is the uniform schema_version: 1 receipt stored at
// ~/.local/state/somewhere/components/<component>.json.
type ComponentReceipt struct {
	SchemaVersion int    `json:"schema_version" yaml:"schema_version"`
	Component     string `json:"component" yaml:"component"`
	Version       string `json:"version" yaml:"version"`
	Commit        string `json:"commit" yaml:"commit"`
	Channel       string `json:"channel" yaml:"channel"`
	DevOverride   bool   `json:"dev_override" yaml:"dev_override"`
	InstalledPath string `json:"installed_path" yaml:"installed_path"`
	BinarySHA256  string `json:"binary_sha256" yaml:"binary_sha256"`
	ServiceUnit   string `json:"service_unit,omitempty" yaml:"service_unit,omitempty"`
	InstalledAt   string `json:"installed_at" yaml:"installed_at"`
}

// ScanVersionsOptions configures local component version, PID digest, and PATH shadow checks.
type ScanVersionsOptions struct {
	HomeDir             string
	PathEnv             string
	HostName            string
	RunningBinaryHashes func() map[string][]string
	RunningDaemonBuild  string
	Now                 func() time.Time
}

// ComponentVersionRow is one unified row for `sw status --versions`.
type ComponentVersionRow struct {
	Host          string `json:"host,omitempty" yaml:"host,omitempty"`
	Component     string `json:"component" yaml:"component"`
	Kind          string `json:"kind,omitempty" yaml:"kind,omitempty"`
	Version       string `json:"version,omitempty" yaml:"version,omitempty"`
	Commit        string `json:"commit,omitempty" yaml:"commit,omitempty"`
	Channel       string `json:"channel,omitempty" yaml:"channel,omitempty"`
	State         string `json:"state" yaml:"state"`
	DevOverride   bool   `json:"dev_override,omitempty" yaml:"dev_override,omitempty"`
	InstalledPath string `json:"installed_path,omitempty" yaml:"installed_path,omitempty"`
	BinarySHA256  string `json:"binary_sha256,omitempty" yaml:"binary_sha256,omitempty"`
	RunningSHA256 string `json:"running_sha256,omitempty" yaml:"running_sha256,omitempty"`
	ShadowPath    string `json:"shadow_path,omitempty" yaml:"shadow_path,omitempty"`
	ServiceUnit   string `json:"service_unit,omitempty" yaml:"service_unit,omitempty"`
	InstalledAt   string `json:"installed_at,omitempty" yaml:"installed_at,omitempty"`
	Age           string `json:"age,omitempty" yaml:"age,omitempty"`
	ReturnChannel string `json:"return_channel,omitempty" yaml:"return_channel,omitempty"`
	Detail        string `json:"detail,omitempty" yaml:"detail,omitempty"`
}

// ComponentReceiptsDir returns ~/.local/state/somewhere/components.
func ComponentReceiptsDir(home string) string {
	return filepath.Join(home, ".local", "state", "somewhere", "components")
}

// validateComponentReceiptPath verifies before flipping .current that the receipt
// directory has no symlink ancestors and that any existing receipt file is regular.
func validateComponentReceiptPath(home, component string) error {
	comp := strings.TrimSpace(component)
	if comp == "" || comp == "." || comp == ".." || strings.ContainsAny(comp, `/\`) {
		return clierror.New("SW_UPDATE_RECEIPT_INVALID", fmt.Sprintf("invalid component receipt name %q", component))
	}
	dir := ComponentReceiptsDir(home)
	if err := validateNoSymlinkAncestors(home, dir); err != nil {
		return clierror.New("SW_UPDATE_INSTALL_FAILED", fmt.Sprintf("unsafe receipt directory for %s", comp)).WithCause(err)
	}
	path := filepath.Join(dir, comp+".json")
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return clierror.New("SW_UPDATE_INSTALL_FAILED", fmt.Sprintf("cannot inspect component receipt for %s", comp)).WithCause(err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return clierror.New("SW_UPDATE_INSTALL_FAILED", fmt.Sprintf("refusing non-regular or symlink component receipt %s", path))
	}
	return nil
}

// WriteComponentReceipt writes receipt atomically to
// ~/.local/state/somewhere/components/<component>.json (0644, parent 0755).
func WriteComponentReceipt(home string, receipt ComponentReceipt) error {
	comp := strings.TrimSpace(receipt.Component)
	if comp == "" || comp == "." || comp == ".." || strings.ContainsAny(comp, `/\`) {
		return clierror.New("SW_UPDATE_RECEIPT_INVALID", fmt.Sprintf("invalid component receipt name %q", receipt.Component))
	}
	if receipt.SchemaVersion == 0 {
		receipt.SchemaVersion = ComponentReceiptSchemaVersion
	}
	receipt.Component = comp
	data, err := json.MarshalIndent(receipt, "", "  ")
	if err != nil {
		return clierror.New("SW_UPDATE_RECEIPT_INVALID", fmt.Sprintf("cannot encode receipt for %s", comp)).WithCause(err)
	}
	path := filepath.Join(ComponentReceiptsDir(home), comp+".json")
	if err := atomicfile.Write(path, append(data, '\n'), 0o644, 0o755); err != nil {
		return clierror.New("SW_UPDATE_INSTALL_FAILED", fmt.Sprintf("cannot write component receipt for %s", comp)).WithCause(err)
	}
	return nil
}

// RemoveComponentReceipt removes ~/.local/state/somewhere/components/<component>.json if it
// exists as a regular file under non-symlink managed directories. Missing files return nil.
func RemoveComponentReceipt(home, component string) error {
	comp := strings.TrimSpace(component)
	if comp == "" || comp == "." || comp == ".." || strings.ContainsAny(comp, `/\`) {
		return clierror.New("SW_UPDATE_RECEIPT_INVALID", fmt.Sprintf("invalid component receipt name %q", component))
	}
	dir := ComponentReceiptsDir(home)
	if err := validateNoSymlinkAncestors(home, dir); err != nil {
		return clierror.New("SW_UPDATE_INSTALL_FAILED", fmt.Sprintf("unsafe receipt directory for %s", comp)).WithCause(err)
	}
	path := filepath.Join(dir, comp+".json")
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return clierror.New("SW_UPDATE_INSTALL_FAILED", fmt.Sprintf("cannot inspect component receipt for %s", comp)).WithCause(err)
	}
	if !info.Mode().IsRegular() {
		return clierror.New("SW_UPDATE_INSTALL_FAILED", fmt.Sprintf("refusing to remove non-regular component receipt %s", path))
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return clierror.New("SW_UPDATE_INSTALL_FAILED", fmt.Sprintf("cannot remove obsolete component receipt for %s", comp)).WithCause(err)
	}
	return nil
}

func (m *Manager) writeHostComponentReceipts(in transactionInput, releaseDir string) error {
	platform := m.platform()
	platRelease := in.manifest.Platforms[platform]
	installedAt := m.clock().Now().UTC().Format(time.RFC3339)
	serviceUnit := daemonServiceUnit(m.HostOS)
	devOverride := in.manifest.Channel == ChannelLocal
	curLink := currentLink(m.installRoot())

	swName := "somewhere"
	if _, ok := platRelease.Components["sw"]; ok {
		swName = "sw"
	} else if info, err := os.Stat(filepath.Join(releaseDir, platform, "sw")); err == nil && info.Mode().IsRegular() {
		swName = "sw"
	}
	swSHA := componentManifestSHA(platRelease, swName, filepath.Join(releaseDir, platform, swName))
	if err := WriteComponentReceipt(m.HomeDir, ComponentReceipt{
		SchemaVersion: ComponentReceiptSchemaVersion,
		Component:     "somewhere",
		Version:       in.releaseVersion,
		Commit:        in.manifest.Commit,
		Channel:       in.manifest.Channel,
		DevOverride:   devOverride,
		InstalledPath: filepath.Join(curLink, platform, swName),
		BinarySHA256:  swSHA,
		ServiceUnit:   serviceUnit,
		InstalledAt:   installedAt,
	}); err != nil {
		return err
	}

	if _, hasSwd := platRelease.Components["swd"]; hasSwd {
		swdPath := filepath.Join(curLink, platform, "swd")
		swdSHA := componentManifestSHA(platRelease, "swd", filepath.Join(releaseDir, platform, "swd"))
		if err := WriteComponentReceipt(m.HomeDir, ComponentReceipt{
			SchemaVersion: ComponentReceiptSchemaVersion,
			Component:     "swd",
			Version:       in.releaseVersion,
			Commit:        in.manifest.Commit,
			Channel:       in.manifest.Channel,
			DevOverride:   devOverride,
			InstalledPath: swdPath,
			BinarySHA256:  swdSHA,
			ServiceUnit:   serviceUnit,
			InstalledAt:   installedAt,
		}); err != nil {
			return err
		}
		if unitPath, unitName := artifactCacheUnitInfo(m.HomeDir, m.HostOS); unitPath != "" {
			if _, statErr := os.Stat(unitPath); statErr == nil {
				if err := WriteComponentReceipt(m.HomeDir, ComponentReceipt{
					SchemaVersion: ComponentReceiptSchemaVersion,
					Component:     "sw-artifact-cache",
					Version:       in.releaseVersion,
					Commit:        in.manifest.Commit,
					Channel:       in.manifest.Channel,
					DevOverride:   devOverride,
					InstalledPath: swdPath,
					BinarySHA256:  swdSHA,
					ServiceUnit:   unitName,
					InstalledAt:   installedAt,
				}); err != nil {
					return err
				}
			} else if err := RemoveComponentReceipt(m.HomeDir, "sw-artifact-cache"); err != nil {
				return err
			}
		} else if err := RemoveComponentReceipt(m.HomeDir, "sw-artifact-cache"); err != nil {
			return err
		}
	} else {
		if err := RemoveComponentReceipt(m.HomeDir, "swd"); err != nil {
			return err
		}
		if err := RemoveComponentReceipt(m.HomeDir, "sw-artifact-cache"); err != nil {
			return err
		}
	}
	return nil
}

func artifactCacheUnitInfo(home, hostOS string) (unitPath, unitName string) {
	switch hostOS {
	case "linux":
		return filepath.Join(home, ".config", "systemd", "user", artifactCacheSystemdUnit), artifactCacheSystemdUnit
	case "darwin":
		return filepath.Join(home, "Library", "LaunchAgents", artifactCacheLaunchdLabel+".plist"), artifactCacheLaunchdLabel
	default:
		return "", ""
	}
}

func componentManifestSHA(plat PlatformRelease, name, path string) string {
	if comp, ok := plat.Components[name]; ok && comp.BinarySHA256 != "" {
		return normalizeSHA256Digest(comp.BinarySHA256)
	}
	if digest, _, err := fileSHA256AndSize(path); err == nil {
		return normalizeSHA256Digest(digest)
	}
	return ""
}

func normalizeSHA256Digest(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	if s == "" {
		return ""
	}
	if strings.HasPrefix(s, "sha256:") {
		return s
	}
	return "sha256:" + s
}

func formatAge(installedAt string, now time.Time) string {
	if strings.TrimSpace(installedAt) == "" {
		return ""
	}
	t, err := time.Parse(time.RFC3339, installedAt)
	if err != nil {
		return ""
	}
	d := now.Sub(t)
	if d < 0 {
		d = 0
	}
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	default:
		return fmt.Sprintf("%dd", int(d.Hours()/24))
	}
}

// VersionStateRank orders component version states by severity:
// error > restart_pending > path_shadow > dev_override > ok.
func VersionStateRank(state string) int {
	switch state {
	case VersionStateError:
		return 4
	case VersionStateRestartPending:
		return 3
	case VersionStatePathShadow:
		return 2
	case VersionStateDevOverride:
		return 1
	default:
		return 0
	}
}

func setStateWithPrecedence(row *ComponentVersionRow, next string) {
	if VersionStateRank(next) > VersionStateRank(row.State) {
		row.State = next
	}
}

// ScanLocalVersions reads component receipts, current/release-manifest.json,
// dev-override.json, installed bundles, unmanaged companion binaries, running PID binary
// hashes, and PATH shadows into unified ComponentVersionRow entries.
func ScanLocalVersions(opts ScanVersionsOptions) ([]ComponentVersionRow, error) {
	home := opts.HomeDir
	if home == "" {
		var err error
		home, err = os.UserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("cannot determine home directory: %w", err)
		}
	}
	pathEnv := opts.PathEnv
	if pathEnv == "" {
		pathEnv = os.Getenv("PATH")
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn().UTC()

	root := InstallRoot(home)
	rowsByComp := make(map[string]*ComponentVersionRow)
	ensureRow := func(comp string) *ComponentVersionRow {
		if r, ok := rowsByComp[comp]; ok {
			return r
		}
		r := &ComponentVersionRow{
			Host:      opts.HostName,
			Component: comp,
			State:     VersionStateOK,
		}
		rowsByComp[comp] = r
		return r
	}

	// 1. Optional dev-override.json (strict schema, bounded regular read, no symlink ancestors).
	devOverride, hasDevOverride, devErr := readDevOverrideFileUnder(home, filepath.Join(root, DevOverrideFilename))
	if devErr != nil {
		r := ensureRow("dev-override")
		r.Kind = "component"
		r.InstalledPath = filepath.Join(root, DevOverrideFilename)
		r.Detail = fmt.Sprintf("invalid dev-override.json: %v", devErr)
		setStateWithPrecedence(r, VersionStateError)
	}

	// 2. Optional current/release-manifest.json (note: current is intentionally a symlink).
	var currentManifest *ReleaseManifest
	if resolvedRoot, rErr := filepath.EvalSymlinks(root); rErr == nil {
		if resolvedCurrent, err := filepath.EvalSymlinks(currentLink(resolvedRoot)); err == nil {
			if raw, readErr := readBoundedRegularFile(resolvedRoot, filepath.Join(resolvedCurrent, ManifestFilename), MaxManifestBytes); readErr == nil {
				if parsed, _, _, _, parseErr := ParseReleaseManifest(raw); parseErr == nil {
					currentManifest = &parsed
				}
			}
		}
	}

	// 3. Component receipts under ~/.local/state/somewhere/components/*.json.
	receiptsDir := ComponentReceiptsDir(home)
	if dirErr := validateNoSymlinkAncestors(home, receiptsDir); dirErr != nil {
		r := ensureRow("components")
		r.Kind = "component"
		r.InstalledPath = receiptsDir
		r.Detail = fmt.Sprintf("unsafe components directory: %v", dirErr)
		setStateWithPrecedence(r, VersionStateError)
	} else if entries, err := os.ReadDir(receiptsDir); err == nil {
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
				continue
			}
			fallbackComp := strings.TrimSuffix(entry.Name(), ".json")
			receiptPath := filepath.Join(receiptsDir, entry.Name())
			raw, readErr := readBoundedRegularFile(home, receiptPath, MaxStateFileBytes)
			if readErr != nil {
				r := ensureRow(fallbackComp)
				r.Kind = "component"
				r.InstalledPath = receiptPath
				r.Detail = fmt.Sprintf("unreadable receipt: %v", readErr)
				setStateWithPrecedence(r, VersionStateError)
				continue
			}
			var rec ComponentReceipt
			if unmarshalErr := json.Unmarshal(raw, &rec); unmarshalErr != nil {
				r := ensureRow(fallbackComp)
				r.Kind = "component"
				r.InstalledPath = receiptPath
				r.Detail = fmt.Sprintf("invalid receipt JSON: %v", unmarshalErr)
				setStateWithPrecedence(r, VersionStateError)
				continue
			}
			comp := strings.TrimSpace(rec.Component)
			if comp == "" {
				comp = fallbackComp
			}
			if rec.SchemaVersion != ComponentReceiptSchemaVersion {
				r := ensureRow(comp)
				r.Kind = "component"
				r.InstalledPath = receiptPath
				r.Detail = fmt.Sprintf("unsupported receipt schema_version %d", rec.SchemaVersion)
				setStateWithPrecedence(r, VersionStateError)
				continue
			}
			if strings.TrimSpace(rec.Component) == "" {
				r := ensureRow(comp)
				r.Kind = "component"
				r.InstalledPath = receiptPath
				r.Detail = "receipt component name is empty"
				setStateWithPrecedence(r, VersionStateError)
				continue
			}
			r := ensureRow(comp)
			r.Kind = "component"
			r.Version = rec.Version
			r.Commit = rec.Commit
			r.Channel = rec.Channel
			r.DevOverride = rec.DevOverride
			r.InstalledPath = rec.InstalledPath
			r.BinarySHA256 = normalizeSHA256Digest(rec.BinarySHA256)
			r.ServiceUnit = rec.ServiceUnit
			r.InstalledAt = rec.InstalledAt
			r.Age = formatAge(rec.InstalledAt, now)
			if rec.DevOverride {
				setStateWithPrecedence(r, VersionStateDevOverride)
			}
		}
	}

	// 4. Synthesize somewhere row from current/release-manifest.json if receipt absent,
	//    and enrich host-managed rows from dev-override.json when active.
	if currentManifest != nil {
		if _, exists := rowsByComp["somewhere"]; !exists {
			platKey := runtime.GOOS + "-" + runtime.GOARCH
			plat := currentManifest.Platforms[platKey]
			swName := "somewhere"
			if _, ok := plat.Components["sw"]; ok {
				swName = "sw"
			}
			r := ensureRow("somewhere")
			r.Kind = "component"
			r.Version = currentManifest.Version
			r.Commit = currentManifest.Commit
			r.Channel = currentManifest.Channel
			r.InstalledPath = filepath.Join(currentLink(root), platKey, swName)
			r.BinarySHA256 = componentManifestSHA(plat, swName, r.InstalledPath)
			r.ServiceUnit = daemonServiceUnit(runtime.GOOS)
			r.InstalledAt = currentManifest.BuildDate
			r.Age = formatAge(currentManifest.BuildDate, now)
			if currentManifest.Channel == ChannelLocal {
				r.DevOverride = true
				setStateWithPrecedence(r, VersionStateDevOverride)
			}
		}
	}
	if hasDevOverride && devOverride.Active {
		for _, comp := range []string{"somewhere", "swd"} {
			r, ok := rowsByComp[comp]
			if !ok {
				if comp == "somewhere" && devOverride.Version != "" {
					r = ensureRow("somewhere")
					r.Kind = "component"
					r.Version = devOverride.Version
					r.Commit = devOverride.Commit
					r.Channel = ChannelLocal
					r.InstalledAt = devOverride.InstalledAt
				} else {
					continue
				}
			}
			r.DevOverride = true
			if r.ReturnChannel == "" {
				r.ReturnChannel = devOverride.ReturnChannel
			}
			if r.Age == "" {
				r.Age = formatAge(devOverride.InstalledAt, now)
			}
			setStateWithPrecedence(r, VersionStateDevOverride)
		}
	}

	// 5. Installed bundles under ~/.local/state/somewhere/bundles/<id>/.
	//    .current is normally a regular text file naming a validated generation digest subdir;
	//    fall back to legacy flat <id>/manifest.json when .current is absent.
	bundlesDir := filepath.Join(home, ".local", "state", "somewhere", "bundles")
	if entries, err := os.ReadDir(bundlesDir); err == nil {
		for _, entry := range entries {
			if !entry.IsDir() {
				continue
			}
			bundleID := entry.Name()
			if _, exists := rowsByComp[bundleID]; exists {
				continue
			}
			bundleDir := filepath.Join(bundlesDir, bundleID)
			activeDir, ok, resolveErr := resolveBundleVersionDir(home, bundleDir)
			if resolveErr != nil {
				r := ensureRow(bundleID)
				r.Kind = "bundle"
				r.InstalledPath = bundleDir
				r.Detail = fmt.Sprintf("invalid bundle layout: %v", resolveErr)
				setStateWithPrecedence(r, VersionStateError)
				continue
			}
			if !ok {
				continue
			}
			r := ensureRow(bundleID)
			r.Kind = "bundle"
			r.InstalledPath = activeDir
			manifestPath := filepath.Join(activeDir, "manifest.json")
			if manifestRaw, err := readBoundedRegularFile(home, manifestPath, MaxStateFileBytes); err == nil {
				var bm struct {
					Version string `json:"version"`
					Commit  string `json:"commit"`
					Channel string `json:"channel"`
				}
				if jsonErr := json.Unmarshal(manifestRaw, &bm); jsonErr != nil {
					r.Detail = fmt.Sprintf("invalid bundle manifest.json: %v", jsonErr)
					setStateWithPrecedence(r, VersionStateError)
				} else {
					r.Version = bm.Version
					r.Commit = bm.Commit
					r.Channel = bm.Channel
				}
			} else if !errors.Is(err, os.ErrNotExist) {
				r.Detail = fmt.Sprintf("unreadable bundle manifest.json: %v", err)
				setStateWithPrecedence(r, VersionStateError)
			}
			installPath := filepath.Join(activeDir, "install.json")
			if installRaw, err := readBoundedRegularFile(home, installPath, MaxStateFileBytes); err == nil {
				var bi struct {
					Executable       string `json:"executable"`
					ExecutableSHA256 string `json:"executable_sha256"`
				}
				if jsonErr := json.Unmarshal(installRaw, &bi); jsonErr != nil {
					if r.Detail == "" {
						r.Detail = fmt.Sprintf("invalid bundle install.json: %v", jsonErr)
					}
					setStateWithPrecedence(r, VersionStateError)
				} else {
					if bi.Executable != "" {
						r.InstalledPath = filepath.Join(activeDir, bi.Executable)
					}
					r.BinarySHA256 = normalizeSHA256Digest(bi.ExecutableSHA256)
				}
			} else if !errors.Is(err, os.ErrNotExist) {
				if r.Detail == "" {
					r.Detail = fmt.Sprintf("unreadable bundle install.json: %v", err)
				}
				setStateWithPrecedence(r, VersionStateError)
			}
		}
	}

	// 6. Unmanaged companion binaries in ~/.local/bin/ without a receipt.
	for _, name := range unmanagedCompanionBinaries {
		if _, exists := rowsByComp[name]; exists {
			continue
		}
		binPath := filepath.Join(home, ".local", "bin", name)
		info, err := os.Stat(binPath)
		if err != nil || info.IsDir() || info.Mode().Perm()&0o111 == 0 {
			continue
		}
		r := ensureRow(name)
		r.Kind = "unmanaged"
		r.InstalledPath = binPath
		if digest, _, hErr := fileSHA256AndSize(binPath); hErr == nil {
			r.BinarySHA256 = normalizeSHA256Digest(digest)
		}
	}

	// 7. Running PID digest check (if ANY running process hash differs from receipt, flag restart_pending).
	runningProbe := opts.RunningBinaryHashes
	if runningProbe == nil {
		runningProbe = probeRunningBinaryHashes
	}
	running := runningProbe()
	swdHashChecked := 0
	swdHashMismatch := false
	for name, hashList := range running {
		r, ok := rowsByComp[name]
		if !ok && name == "sw-artifact-cache" {
			r = rowsByComp["swd"]
		}
		if r == nil || r.BinarySHA256 == "" {
			continue
		}
		for _, runningHashRaw := range hashList {
			runningHash := normalizeSHA256Digest(runningHashRaw)
			if runningHash == "" {
				continue
			}
			if name == "swd" {
				swdHashChecked++
			}
			if runningHash == r.BinarySHA256 {
				continue
			}
			if name == "swd" {
				swdHashMismatch = true
			}
			r.RunningSHA256 = runningHash
			setStateWithPrecedence(r, VersionStateRestartPending)
			if r.Detail == "" {
				r.Detail = fmt.Sprintf("running %s binary differs from installed receipt", name)
			}
			break
		}
	}
	swdHashVerified := swdHashChecked > 0 && !swdHashMismatch

	// 7b. Live daemon build comparison from sw-api.sock when provided.
	if opts.RunningDaemonBuild != "" {
		if r := rowsByComp["swd"]; r != nil && r.Version != "" {
			if runningDaemonBuildDiffers(opts.RunningDaemonBuild, r.Version, r.Commit) {
				if !swdHashVerified || r.Channel != ChannelLocal || !runningDaemonCommitMatches(opts.RunningDaemonBuild, r.Commit) {
					setStateWithPrecedence(r, VersionStateRestartPending)
					if r.Detail == "" {
						r.Detail = fmt.Sprintf("running swd build %q differs from installed version %s", opts.RunningDaemonBuild, r.Version)
					}
				}
			}
		}
	}

	// 8. PATH shadow detection.
	for _, name := range pathShadowCheckNames {
		expectedPath := filepath.Join(home, ".local", "bin", name)
		if _, err := os.Stat(expectedPath); err != nil {
			continue
		}
		shadow := findPathShadow(pathEnv, name, expectedPath)
		if shadow == "" {
			continue
		}
		r, ok := rowsByComp[name]
		if !ok && name == "sw" {
			r = rowsByComp["somewhere"]
		}
		if r == nil {
			r = ensureRow(name)
			r.Kind = "component"
			r.InstalledPath = expectedPath
		}
		r.ShadowPath = shadow
		setStateWithPrecedence(r, VersionStatePathShadow)
	}

	out := make([]ComponentVersionRow, 0, len(rowsByComp))
	for _, r := range rowsByComp {
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Component < out[j].Component
	})
	return out, nil
}

// findPathShadow walks pathEnv and returns the first executable named name that resolves
// (via EvalSymlinks) to a different file than expectedPath, or empty when expectedPath wins.
func findPathShadow(pathEnv, name, expectedPath string) string {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
		return ""
	}
	expectedResolved, err := filepath.EvalSymlinks(expectedPath)
	if err != nil {
		expectedResolved = filepath.Clean(expectedPath)
	}
	for _, dir := range filepath.SplitList(pathEnv) {
		if dir == "" {
			continue
		}
		candidate := filepath.Join(filepath.Clean(dir), name)
		info, statErr := os.Stat(candidate) // #nosec G703 -- PATH lookup of validated binary basename.
		if statErr != nil || info.IsDir() || info.Mode().Perm()&0o111 == 0 {
			continue
		}
		candResolved, rErr := filepath.EvalSymlinks(candidate)
		if rErr != nil {
			candResolved = filepath.Clean(candidate)
		}
		if candResolved == expectedResolved {
			return ""
		}
		return candidate
	}
	return ""
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func isBundleDigestName(name string) bool {
	if isLowerHex64(name) {
		return true
	}
	if rest, ok := strings.CutPrefix(name, "sha256-"); ok {
		return isLowerHex64(rest)
	}
	return false
}

func resolveBundlePointerPath(bundleDir, pointer string) (string, bool) {
	if pointer == "" || strings.Contains(pointer, "\\") {
		return "", false
	}
	if !strings.Contains(pointer, "/") {
		if !isBundleDigestName(pointer) {
			return "", false
		}
		return filepath.Join(bundleDir, pointer), true
	}
	rest, ok := strings.CutPrefix(pointer, "generations/")
	if !ok || strings.Contains(rest, "/") || !isBundleDigestName(rest) {
		return "", false
	}
	return filepath.Join(bundleDir, "generations", rest), true
}

func resolveBundleVersionDir(home, bundleDir string) (string, bool, error) {
	if err := validateNoSymlinkAncestors(home, bundleDir); err != nil {
		return "", false, err
	}
	ptrPath := filepath.Join(bundleDir, ".current")
	ptrInfo, err := os.Lstat(ptrPath)
	if err == nil {
		if ptrInfo.Mode()&os.ModeSymlink != 0 {
			return "", false, fmt.Errorf("%s must not be a symlink", ptrPath)
		}
		if !ptrInfo.Mode().IsRegular() {
			return "", false, fmt.Errorf("%s must be a regular file", ptrPath)
		}
		raw, readErr := readBoundedRegularFile(home, ptrPath, MaxStateFileBytes)
		if readErr != nil {
			return "", false, readErr
		}
		digest := strings.TrimSpace(string(raw))
		genDir, ok := resolveBundlePointerPath(bundleDir, digest)
		if !ok {
			return "", false, fmt.Errorf("%s contains invalid generation pointer %q", ptrPath, digest)
		}
		if err := validateNoSymlinkAncestors(home, genDir); err != nil {
			return "", false, err
		}
		genInfo, genErr := os.Lstat(genDir)
		if genErr != nil {
			return "", false, fmt.Errorf("%s points to missing generation %q: %w", ptrPath, digest, genErr)
		}
		if genInfo.Mode()&os.ModeSymlink != 0 {
			return "", false, fmt.Errorf("generation directory %s must not be a symlink", genDir)
		}
		if !genInfo.IsDir() {
			return "", false, fmt.Errorf("generation path %s is not a directory", genDir)
		}
		return genDir, true, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", false, err
	}
	// Legacy flat layout: <id>/manifest.json directly inside bundleDir.
	flatManifest := filepath.Join(bundleDir, "manifest.json")
	if _, statErr := os.Lstat(flatManifest); statErr == nil {
		if err := validateNoSymlinkAncestors(home, flatManifest); err != nil {
			return "", false, err
		}
		return bundleDir, true, nil
	}
	return "", false, nil
}

func parseDaemonBuild(runningBuild string) (runningVer, runningCommit string, ok bool) {
	fields := strings.Fields(runningBuild)
	if len(fields) == 0 {
		return "", "", false
	}
	runningVer = fields[0]
	if len(fields) >= 2 && fields[0] == "swd" {
		runningVer = fields[1]
		if len(fields) >= 3 {
			runningCommit = fields[2]
		}
	}
	return runningVer, runningCommit, true
}

func commitsMatch(a, b string) bool {
	a = strings.TrimSpace(a)
	b = strings.TrimSpace(b)
	return strings.HasPrefix(a, b) || strings.HasPrefix(b, a)
}

func localDevBuildCommit(v string) string {
	if !version.IsLocalBuild(v) {
		return ""
	}
	parts := strings.SplitN(v, "-", 3)
	if len(parts) != 3 {
		return ""
	}
	return parts[2]
}

func runningDaemonCommitMatches(runningBuild, receiptCommit string) bool {
	runningVer, runningCommit, ok := parseDaemonBuild(runningBuild)
	if !ok {
		return true
	}
	rc := strings.TrimSpace(receiptCommit)
	if rc == "" {
		return true
	}
	if runningCommit != "" && runningCommit != "unknown" {
		return commitsMatch(runningCommit, rc)
	}
	if verCommit := localDevBuildCommit(runningVer); verCommit != "" {
		return commitsMatch(verCommit, rc)
	}
	return true
}

func runningDaemonBuildDiffers(runningBuild, receiptVersion, receiptCommit string) bool {
	runningVer, runningCommit, ok := parseDaemonBuild(runningBuild)
	if !ok {
		return false
	}
	if runningCommit != "" && runningCommit != "unknown" && receiptCommit != "" {
		if !commitsMatch(runningCommit, receiptCommit) {
			return true
		}
	}
	if runningVer != receiptVersion {
		// Local dev installs stamp the receipt with install time (dev-<now>-<commit>)
		// while swd embeds commit time (dev-<commit-time>-<commit>). Compare commit
		// identity instead of timestamp for two local dev-* builds; signed releases
		// still require exact version equality.
		if runCommitSuffix, recCommitSuffix := localDevBuildCommit(runningVer), localDevBuildCommit(receiptVersion); runCommitSuffix != "" && recCommitSuffix != "" {
			if !commitsMatch(runCommitSuffix, recCommitSuffix) {
				return true
			}
			if receiptCommit != "" && !commitsMatch(runCommitSuffix, receiptCommit) {
				return true
			}
			if runningCommit != "" && runningCommit != "unknown" && !commitsMatch(runningCommit, recCommitSuffix) {
				return true
			}
			return false
		}
		return true
	}
	return false
}

func appendUniqueHash(dst map[string][]string, name, digest string) {
	if digest == "" {
		return
	}
	for _, existing := range dst[name] {
		if existing == digest {
			return
		}
	}
	dst[name] = append(dst[name], digest)
}

func probeRunningBinaryHashes() map[string][]string {
	switch runtime.GOOS {
	case "linux":
		return probeLinuxRunningHashes()
	case "darwin":
		return probeDarwinRunningHashes()
	default:
		return nil
	}
}

func probeLinuxRunningHashes() map[string][]string {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	hashes := make(map[string][]string)
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid := entry.Name()
		if !isAllDigits(pid) {
			continue
		}
		exeLink := filepath.Join("/proc", pid, "exe")
		target, err := os.Readlink(exeLink)
		if err != nil {
			continue
		}
		base := strings.TrimSuffix(filepath.Base(target), " (deleted)")
		args := readProcCmdlineArgs(filepath.Join("/proc", pid, "cmdline"))
		name := matchRunningTargetArgs(base, args)
		if name == "" {
			continue
		}
		if digest, err := hashFileDirect(exeLink); err == nil {
			appendUniqueHash(hashes, name, digest)
		}
	}
	return hashes
}

func readProcCmdlineArgs(cmdlinePath string) []string {
	raw, err := os.ReadFile(filepath.Clean(cmdlinePath)) // #nosec G304 -- /proc/<pid>/cmdline.
	if err != nil || len(raw) == 0 {
		return nil
	}
	parts := strings.Split(string(raw), "\x00")
	args := make([]string, 0, len(parts))
	for _, p := range parts {
		if p != "" {
			args = append(args, p)
		}
	}
	return args
}

func probeDarwinRunningHashes() map[string][]string {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	r := runner.ExecRunner{}
	res, err := r.Run(ctx, runner.Command{
		Name: "ps",
		Args: []string{"-axo", "pid=,args="},
	})
	if err != nil {
		return nil
	}
	hashes := make(map[string][]string)
	for _, line := range strings.Split(string(res.Stdout), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		pid := fields[0]
		if !isAllDigits(pid) {
			continue
		}
		args := fields[1:]
		base := filepath.Base(args[0])
		name := matchRunningTargetArgs(base, args)
		if name == "" {
			continue
		}
		exePath := darwinExecutablePath(ctx, r, pid, base, args[0])
		if exePath == "" || !filepath.IsAbs(exePath) {
			continue
		}
		if digest, err := hashFileDirect(exePath); err == nil {
			appendUniqueHash(hashes, name, digest)
		}
	}
	return hashes
}

func darwinExecutablePath(ctx context.Context, r runner.Runner, pid, targetBase, fallback string) string {
	if isAllDigits(pid) {
		if res, err := r.Run(ctx, runner.Command{
			Name: "lsof",
			Args: []string{"-nP", "-p", pid, "-a", "-d", "txt", "-Fn"},
		}); err == nil {
			if p := parseLsofTxtPath(string(res.Stdout), targetBase); p != "" {
				return p
			}
		}
	}
	if filepath.IsAbs(fallback) {
		return fallback
	}
	return ""
}

// parseLsofTxtPath extracts the mapped main executable path from `lsof -nP -p <pid> -a -d txt -Fn`.
func parseLsofTxtPath(out, targetBase string) string {
	firstAbs := ""
	for _, line := range strings.Split(out, "\n") {
		path, ok := strings.CutPrefix(strings.TrimRight(line, "\r"), "n")
		if !ok || !filepath.IsAbs(path) {
			continue
		}
		if targetBase != "" && filepath.Base(path) == targetBase {
			return path
		}
		if firstAbs == "" {
			firstAbs = path
		}
	}
	return firstAbs
}

func matchRunningTargetArgs(base string, args []string) string {
	if base == "swd" && isServeArtifactsArgs(args) {
		return "sw-artifact-cache"
	}
	if _, ok := runningBinaryTargets[base]; ok {
		return base
	}
	if (base == "sw" || base == "somewhere") && isServeArtifactsArgs(args) {
		return "sw-artifact-cache"
	}
	return ""
}

func isServeArtifactsArgs(args []string) bool {
	for _, arg := range args {
		if arg == "--serve-artifacts" || strings.HasPrefix(arg, "--serve-artifacts=") {
			return true
		}
	}
	return false
}

func hashFileDirect(path string) (string, error) {
	f, err := os.Open(filepath.Clean(path)) // #nosec G304 -- live procfs exe or absolute binary path.
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
