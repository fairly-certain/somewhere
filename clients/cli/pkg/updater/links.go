package updater

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
)

// The active, current, previous, and ~/.local/bin/* links: switched atomically,
// restored on failure, and activated only onto trusted targets.

func (m *Manager) switchLink(target, link string) error {
	if m.SwitchLink != nil {
		return m.SwitchLink(target, link)
	}
	return AtomicSymlink(target, link)
}

func (m *Manager) restoreLink(link, installedTarget, oldTarget string, existed bool) error {
	if existed {
		return m.switchLink(oldTarget, link)
	}
	current, err := os.Readlink(link)
	if err != nil {
		return clierror.New("SW_UPDATE_ACTIVATE_FAILED", "cannot inspect staged rollback link").WithCause(err)
	}
	if current != installedTarget {
		return clierror.New("SW_UPDATE_COLLISION", "refusing to remove an unexpectedly changed rollback link")
	}
	if err := os.Remove(link); err != nil {
		return clierror.New("SW_UPDATE_ACTIVATE_FAILED", "cannot restore rollback link state").WithCause(err)
	}
	return nil
}

// AtomicSymlink points link at target in one rename, so a reader of link sees the old
// target or the new one and never a missing link: the active forge link, current, previous,
// and the forged build link.
func AtomicSymlink(target, link string) error {
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		return clierror.New("SW_UPDATE_ACTIVATE_FAILED", "cannot create link directory").WithCause(err)
	}
	tempFile, err := os.CreateTemp(filepath.Dir(link), "."+filepath.Base(link)+".new-")
	if err != nil {
		return clierror.New("SW_UPDATE_ACTIVATE_FAILED", "cannot reserve staged link path").WithCause(err)
	}
	temp := tempFile.Name()
	if err := errors.Join(tempFile.Close(), os.Remove(temp)); err != nil {
		return clierror.New("SW_UPDATE_ACTIVATE_FAILED", "cannot prepare staged link path").WithCause(err)
	}
	if err := os.Symlink(target, temp); err != nil {
		return clierror.New("SW_UPDATE_ACTIVATE_FAILED", "cannot stage active link").WithCause(err)
	}
	if err := os.Rename(temp, link); err != nil { //nolint:forbidigo // ok(files): swaps a symlink into place
		_ = os.Remove(temp)
		return clierror.New("SW_UPDATE_ACTIVATE_FAILED", "cannot switch active link").WithCause(err)
	}
	return nil
}

func (m *Manager) installRoot() string { return InstallRoot(m.HomeDir) }

// InstallRoot is where Forge's installed builds live under home.
func InstallRoot(home string) string {
	return filepath.Join(home, ".local", "share", ProductDirectory)
}

func releasesDir(root string) string { return filepath.Join(root, "releases") }
func currentLink(root string) string { return filepath.Join(root, "current") }
func previousLink(root string) string {
	return filepath.Join(root, "previous")
}

func (m *Manager) activePath() string {
	return filepath.Join(m.HomeDir, ".local", "bin", "somewhere")
}

func (m *Manager) errOut() io.Writer {
	if m.ErrOut != nil {
		return m.ErrOut
	}
	return os.Stderr
}

func (m *Manager) pathEnv() string {
	if m.PathEnv != nil {
		return m.PathEnv()
	}
	return os.Getenv("PATH")
}

func (m *Manager) binPath(name string) string {
	return filepath.Join(m.HomeDir, ".local", "bin", name)
}

type linkSnapshot struct {
	hadCurrent        bool
	prevCurrentTarget string
	hadPrevious       bool
	prevPrevious      string
	hadForge          bool
	prevForgeTarget   string
	hadForged         bool
	prevForgedTarget  string
	changedForged     bool
	companionSnapshot []companionBackup
}

type companionBackup struct {
	link      string
	existed   bool
	oldTarget string
	newTarget string
}

func (m *Manager) preflightLinks(releaseDir string, applyDaemon bool) (linkSnapshot, error) {
	root := m.installRoot()
	platform := m.platform()
	var snap linkSnapshot

	prevCur, hadCur, err := optionalTrustedLink(currentLink(root), root, platform)
	if err != nil {
		return snap, err
	}
	snap.hadCurrent, snap.prevCurrentTarget = hadCur, prevCur

	prevPrev, hadPrev, err := optionalTrustedLink(previousLink(root), root, platform)
	if err != nil {
		return snap, err
	}
	snap.hadPrevious, snap.prevPrevious = hadPrev, prevPrev

	forgeTarget, hadForge, err := isManagedBinLink(m.activePath(), root)
	if err != nil {
		return snap, err
	}
	if hadForge {
		// Also run full trustedLink verification on ~/.local/bin/forge.
		verifiedTarget, trustErr := trustedLink(m.activePath(), root, platform)
		if trustErr != nil {
			return snap, trustErr
		}
		forgeTarget = verifiedTarget
	}
	snap.hadForge, snap.prevForgeTarget = hadForge, forgeTarget

	forgedTarget, hadForged, err := isManagedBinLink(m.binPath("swd"), root)
	if err != nil {
		if applyDaemon {
			return snap, err
		}
	} else {
		snap.hadForged, snap.prevForgedTarget = hadForged, forgedTarget
	}
	_ = releaseDir
	return snap, nil
}

func (m *Manager) activateRelease(releaseDir, releaseVersion string, manifest ReleaseManifest, applyDaemon, daemonManaged bool) (Result, linkSnapshot, error) {
	root := m.installRoot()
	platform := m.platform()
	active := m.activePath()

	snap, err := m.preflightLinks(releaseDir, applyDaemon)
	if err != nil {
		return Result{}, snap, err
	}

	// Verify the target release has an executable somewhere binary for this host.
	if err := verifyExecutableRegularFile(filepath.Join(releaseDir, platform, "somewhere"), active); err != nil {
		return Result{}, snap, err
	}
	if err := os.MkdirAll(filepath.Dir(active), 0o755); err != nil {
		return Result{}, snap, clierror.New("SW_UPDATE_ACTIVATE_FAILED", "cannot create executable directory").WithCause(err)
	}

	// Determine what `previous` should point to before flipping `current`.
	newPrevTarget := ""
	switch {
	case snap.hadCurrent && filepath.Clean(snap.prevCurrentTarget) != filepath.Clean(releaseDir):
		newPrevTarget = snap.prevCurrentTarget
	case !snap.hadCurrent && snap.hadForge && snap.prevForgeTarget != "":
		// Migrating from pre-Stage-0 versions/<ver>/<platform>/{somewhere,forge} install.
		newPrevTarget = snap.prevForgeTarget
	}

	prevLinkPath := previousLink(root)
	restorePrev := func() error { return nil }
	if newPrevTarget != "" {
		if err := m.switchLink(newPrevTarget, prevLinkPath); err != nil {
			return Result{}, snap, err
		}
		restorePrev = func() error {
			return m.restoreLink(prevLinkPath, newPrevTarget, snap.prevPrevious, snap.hadPrevious)
		}
	}

	curLinkPath := currentLink(root)
	if err := m.switchLink(releaseDir, curLinkPath); err != nil {
		return Result{}, snap, errors.Join(err, restorePrev())
	}

	currentForgeTarget := filepath.Join(curLinkPath, platform, "somewhere")
	if !snap.hadForge || snap.prevForgeTarget != currentForgeTarget {
		if err := m.switchLink(currentForgeTarget, active); err != nil {
			rollbackCur := m.restoreLink(curLinkPath, releaseDir, snap.prevCurrentTarget, snap.hadCurrent)
			return Result{}, snap, errors.Join(err, rollbackCur, restorePrev())
		}
	}

	// Link ~/.local/bin/sw -> <installRoot>/current/<platform>/sw (falling back to somewhere
	// when the release omits a separate sw shim) without ever overwriting an unrelated file
	// or foreign symlink, and warn if another `sw` precedes ~/.local/bin/sw on PATH.
	swLink := m.binPath("sw")
	swTargetName := "somewhere"
	if info, statErr := os.Stat(filepath.Join(releaseDir, platform, "sw")); statErr == nil && info.Mode().IsRegular() {
		swTargetName = "sw"
	}
	oldSwTarget, hadSw, swColErr := isManagedBinLink(swLink, root)
	if swColErr != nil {
		_, _ = fmt.Fprintf(m.errOut(),
			"notice: %s already belongs to another tool and was left untouched; add `alias sw=somewhere` to your shell rc if you want the short name.\n",
			swLink)
	} else {
		wantSwTarget := filepath.Join(curLinkPath, platform, swTargetName)
		if !hadSw || oldSwTarget != wantSwTarget {
			if err := m.switchLink(wantSwTarget, swLink); err != nil {
				undoErr := m.restoreSnapshot(snap, releaseDir)
				return Result{}, snap, errors.Join(err, undoErr)
			}
			snap.companionSnapshot = append(snap.companionSnapshot, companionBackup{
				link: swLink, existed: hadSw, oldTarget: oldSwTarget, newTarget: wantSwTarget,
			})
		}
		if shadow := shadowedSwOnPath(m.pathEnv(), swLink, root); shadow != "" {
			_, _ = fmt.Fprintf(m.errOut(),
				"notice: another `sw` executable at %s precedes %s on PATH; add `alias sw=somewhere` to your shell rc to use Somewhere as `sw`.\n",
				shadow, swLink)
		}
	}

	// Point host companion symlinks under ~/.local/bin/<bin> -> <installRoot>/current/<platform>/<bin>
	// when present and non-colliding.
	platRelease := manifest.Platforms[platform]
	for _, binName := range []string{"sw-netd", "sw-vpnd", "sw-broker", "sw-conform", "sw-machined"} {
		if _, ok := platRelease.Components[binName]; !ok {
			continue
		}
		binFile := filepath.Join(releaseDir, platform, binName)
		if info, statErr := os.Stat(binFile); statErr != nil || !info.Mode().IsRegular() {
			continue
		}
		linkPath := m.binPath(binName)
		oldTarget, existed, colErr := isManagedBinLink(linkPath, root)
		if colErr != nil {
			// Non-colliding: skip unmanaged existing file/symlink for optional companions.
			continue
		}
		wantTarget := filepath.Join(curLinkPath, platform, binName)
		if !existed || oldTarget != wantTarget {
			if err := m.switchLink(wantTarget, linkPath); err != nil {
				// Best-effort undo on companion link failure.
				undoErr := m.restoreSnapshot(snap, releaseDir)
				return Result{}, snap, errors.Join(err, undoErr)
			}
			snap.companionSnapshot = append(snap.companionSnapshot, companionBackup{
				link: linkPath, existed: existed, oldTarget: oldTarget, newTarget: wantTarget,
			})
		}
	}

	// Link ~/.local/bin/swd -> <installRoot>/current/<platform>/swd when swd is in
	// the release and daemon apply or managed daemon is active.
	daemonApplied := false
	if _, hasForged := platRelease.Components["swd"]; hasForged && (applyDaemon || daemonManaged) {
		forgedLink := m.binPath("swd")
		wantForged := filepath.Join(curLinkPath, platform, "swd")
		if !snap.hadForged || snap.prevForgedTarget != wantForged {
			if err := m.switchLink(wantForged, forgedLink); err != nil {
				undoErr := m.restoreSnapshot(snap, releaseDir)
				return Result{}, snap, errors.Join(err, undoErr)
			}
			snap.changedForged = true
		}
		daemonApplied = true
	}

	prevDisplay := newPrevTarget
	if prevDisplay == "" {
		prevDisplay = snap.prevForgeTarget
	}
	return Result{
		Version:        releaseVersion,
		ActivePath:     active,
		PreviousTarget: prevDisplay,
		ReleaseDir:     releaseDir,
		DaemonApplied:  daemonApplied,
	}, snap, nil
}

// shadowedSwOnPath reports the first executable `sw` on pathEnv that precedes swLink's
// directory and does not resolve inside installRoot, or empty if swLink wins on PATH.
func shadowedSwOnPath(pathEnv, swLink, installRoot string) string {
	binDir := filepath.Clean(filepath.Dir(swLink))
	cleanRoot := filepath.Clean(installRoot)
	for _, dir := range filepath.SplitList(pathEnv) {
		if dir == "" {
			continue
		}
		cleanDir := filepath.Clean(dir)
		if cleanDir == binDir {
			return ""
		}
		candidate := filepath.Join(cleanDir, "sw")
		info, err := os.Stat(candidate)
		if err != nil || info.IsDir() || info.Mode().Perm()&0o111 == 0 {
			continue
		}
		if resolved, rErr := filepath.EvalSymlinks(candidate); rErr == nil {
			if resolvedRoot, rrErr := filepath.EvalSymlinks(cleanRoot); rrErr == nil {
				if rel, relErr := filepath.Rel(resolvedRoot, resolved); relErr == nil && rel != ".." && !filepath.IsAbs(rel) && len(rel) > 0 && rel[0] != '.' {
					continue
				}
			}
		}
		return candidate
	}
	return ""
}

func (m *Manager) restoreSnapshot(snap linkSnapshot, stagedReleaseDir string) error {
	root := m.installRoot()
	platform := m.platform()
	curLinkPath := currentLink(root)
	prevLinkPath := previousLink(root)
	var errs []error

	if snap.changedForged {
		if err := m.restoreLink(m.binPath("swd"), filepath.Join(curLinkPath, platform, "swd"), snap.prevForgedTarget, snap.hadForged); err != nil {
			errs = append(errs, err)
		}
	}
	for i := len(snap.companionSnapshot) - 1; i >= 0; i-- {
		c := snap.companionSnapshot[i]
		if err := m.restoreLink(c.link, c.newTarget, c.oldTarget, c.existed); err != nil {
			errs = append(errs, err)
		}
	}
	currentForgeTarget := filepath.Join(curLinkPath, platform, "somewhere")
	if !snap.hadForge || snap.prevForgeTarget != currentForgeTarget {
		if err := m.restoreLink(m.activePath(), currentForgeTarget, snap.prevForgeTarget, snap.hadForge); err != nil {
			errs = append(errs, err)
		}
	}
	if err := m.restoreLink(curLinkPath, stagedReleaseDir, snap.prevCurrentTarget, snap.hadCurrent); err != nil {
		errs = append(errs, err)
	}
	if snap.hadCurrent && filepath.Clean(snap.prevCurrentTarget) != filepath.Clean(stagedReleaseDir) {
		if err := m.restoreLink(prevLinkPath, snap.prevCurrentTarget, snap.prevPrevious, snap.hadPrevious); err != nil {
			errs = append(errs, err)
		}
	} else if !snap.hadCurrent && snap.hadForge && snap.prevForgeTarget != "" {
		if err := m.restoreLink(prevLinkPath, snap.prevForgeTarget, snap.prevPrevious, snap.hadPrevious); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
