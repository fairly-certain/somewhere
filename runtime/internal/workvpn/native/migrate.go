package native

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn/helper"
)

// The first native gateway ran under the names it was tried out with: the tailnet node
// forge-native-spike, the state folder vpn-native-spike beside vpn-native, and the root
// helper in /usr/local/libexec/forge-vpn-spike. Migration moves a gateway to the final
// names: the node forge-gateway, the state folder vpn-native and the helper in
// /usr/local/libexec/forge-vpn. Moving the state folder keeps the node's identity, so its
// tailnet address stays and only its name changes. The profile's client.conf names the
// keys by absolute path in the helper's folder, so the migration points those at the final
// folder too. The helper's move needs root, so it is left to sudo sw-vpn-helper
// install, which copies the corrected profile and retires the old helper itself.

// LegacyHostname is the first native gateway's tailnet name.
const LegacyHostname = "forge-native-spike"

// LegacyStateDir is the first native gateway's state folder under home.
func LegacyStateDir(home string) string {
	return filepath.Join(home, ".local", "state", "somewhere", "vpn-native-spike")
}

// Files is what the migration reads and changes; OSFiles is the computer's own.
type Files interface {
	ReadFile(path string) ([]byte, error)
	WriteFile(path string, data []byte) error
	ReadDir(path string) ([]fs.DirEntry, error)
	Stat(path string) (fs.FileInfo, error)
	Rename(from, to string) error
	Remove(path string) error
}

// OSFiles is Files on this computer. Writes are atomic and private.
type OSFiles struct{}

// ReadFile implements Files.
func (OSFiles) ReadFile(path string) ([]byte, error) { return os.ReadFile(path) } // #nosec G304 -- the gateway's own settings.

// WriteFile implements Files.
func (OSFiles) WriteFile(path string, data []byte) error {
	return atomicfile.Write(path, data, 0o600, 0o700)
}

// ReadDir implements Files.
func (OSFiles) ReadDir(path string) ([]fs.DirEntry, error) { return os.ReadDir(path) }

// Stat implements Files.
func (OSFiles) Stat(path string) (fs.FileInfo, error) { return os.Stat(path) }

// Rename implements Files.
func (OSFiles) Rename(from, to string) error { return os.Rename(from, to) } //nolint:forbidigo // ok(files): the Files seam renames whole files that atomicfile wrote

// Remove implements Files.
func (OSFiles) Remove(path string) error { return os.Remove(path) }

// Migration is the move of one gateway to the final names. Settings is its settings file,
// in the profile folder beside helper.json.
type Migration struct {
	Home     string
	Settings string
	Files    Files
}

// Pending lists what still carries an old name, without the root helper's folder, which
// HelperPending reports.
func (m Migration) Pending() ([]string, error) {
	var out []string
	if _, err := m.Files.Stat(LegacyStateDir(m.Home)); err == nil {
		out = append(out, "the state folder "+LegacyStateDir(m.Home))
	}
	s, err := m.settings()
	if err != nil {
		return nil, err
	}
	if s.Hostname != Hostname {
		out = append(out, "the node name "+s.Hostname)
	}
	if s.StateDir != StateDir(m.Home) {
		out = append(out, "the settings' state folder "+s.StateDir)
	}
	h, err := m.helperConfig()
	if err != nil {
		return nil, err
	}
	if filepath.Dir(h.Profile) != helper.InstallDir {
		out = append(out, "helper.json's folder "+filepath.Dir(h.Profile))
	}
	_, legacy, err := m.profile()
	if err != nil {
		return nil, err
	}
	if legacy {
		out = append(out, ProfilePending)
	}
	return out, nil
}

// ProfilePending is Pending's entry for a profile client.conf that names the first
// helper's folder.
const ProfilePending = "client.conf names " + helper.LegacyInstallDir

// HelperPending reports whether the root helper's move is still to do; HelperWaiting says why.
func (m Migration) HelperPending() bool { return m.HelperWaiting() != "" }

// HelperWaiting says why the root helper's install in the final folder is still to do,
// empty when it is not: the helper still runs from its first folder, or the installed
// client.conf, or the person's copy it is installed from, names that folder. The installed
// client.conf is root's alone, so where it cannot be read, a profile client.conf changed
// after it was installed (its modification time, which stat reads) means the install has
// not yet copied the corrected profile.
func (m Migration) HelperWaiting() string {
	if _, err := m.Files.Stat(helper.LegacyInstallDir); err == nil {
		return "the root helper still runs from " + helper.LegacyInstallDir
	}
	installed := filepath.Join(helper.InstallDir, "client.conf")
	if conf, err := m.Files.ReadFile(installed); err == nil {
		if _, legacy := relocated(conf); legacy {
			return installed + " names " + helper.LegacyInstallDir
		}
	}
	if _, legacy, err := m.profile(); err == nil && legacy {
		return "the profile's " + ProfilePending
	}
	installedInfo, err := m.Files.Stat(installed)
	if err != nil || installedInfo == nil {
		return ""
	}
	if profileInfo, err := m.Files.Stat(m.profilePath()); err == nil && profileInfo != nil && profileInfo.ModTime().After(installedInfo.ModTime()) {
		return installed + " predates the profile's client.conf"
	}
	return ""
}

// Apply moves the state folder's contents into StateDir and rewrites settings.json and
// helper.json with the final names. The gateway must be stopped first: it holds the
// state. A control socket left behind is removed; the gateway opens a new one. Apply
// changes nothing that already holds, so it is safe to run again.
func (m Migration) Apply() error {
	legacy, target := LegacyStateDir(m.Home), StateDir(m.Home)
	entries, err := m.Files.ReadDir(legacy)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return err
	default:
		// Every name is checked before anything moves, so a refusal leaves both folders whole.
		for _, entry := range entries {
			to := filepath.Join(target, entry.Name())
			if _, err := m.Files.Stat(to); err == nil && entry.Name() != "control.sock" {
				return fmt.Errorf("%s is already there; move %s by hand", to, filepath.Join(legacy, entry.Name()))
			}
		}
		for _, entry := range entries {
			from := filepath.Join(legacy, entry.Name())
			if entry.Name() == "control.sock" {
				if err := m.Files.Remove(from); err != nil && !errors.Is(err, fs.ErrNotExist) {
					return err
				}
				continue
			}
			if err := m.Files.Rename(from, filepath.Join(target, entry.Name())); err != nil {
				return err
			}
		}
		if err := m.Files.Remove(legacy); err != nil {
			return err
		}
	}
	s, err := m.settings()
	if err != nil {
		return err
	}
	if s.Hostname != Hostname || s.StateDir != target {
		s.Hostname, s.StateDir = Hostname, target
		if err := m.write(m.Settings, s); err != nil {
			return err
		}
	}
	h, err := m.helperConfig()
	if err != nil {
		return err
	}
	if dir := filepath.Dir(h.Profile); dir != helper.InstallDir {
		h.OpenVPN = moved(h.OpenVPN, dir)
		h.Profile = moved(h.Profile, dir)
		if err := m.write(m.helperPath(), h); err != nil {
			return err
		}
	}
	conf, named, err := m.profile()
	if err != nil || !named {
		return err
	}
	return m.Files.WriteFile(m.profilePath(), conf)
}

// relocated is client.conf with each file directive that names the first helper's folder
// pointed at the final one, as MacProfile writes it for that folder, and whether any did.
// Every other line, and every other word of a changed line, is left as it is.
func relocated(conf []byte) ([]byte, bool) {
	var out strings.Builder
	changed := false
	for line := range strings.Lines(string(conf)) {
		fields := strings.Fields(line)
		if len(fields) >= 2 && slices.Contains(helper.ProfileFileDirectives, fields[0]) {
			if rest, ok := strings.CutPrefix(fields[1], helper.LegacyInstallDir+"/"); ok {
				line = strings.Replace(line, fields[1], helper.InstallDir+"/"+rest, 1)
				changed = true
			}
		}
		out.WriteString(line)
	}
	return []byte(out.String()), changed
}

func (m Migration) profilePath() string {
	return filepath.Join(filepath.Dir(m.Settings), "client.conf")
}

// profile is the profile's client.conf with the final folder, and whether it named the
// first; a profile without client.conf names neither.
func (m Migration) profile() ([]byte, bool, error) {
	conf, err := m.Files.ReadFile(m.profilePath())
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	conf, legacy := relocated(conf)
	return conf, legacy, nil
}

// moved is path under the final install folder when it was under dir.
func moved(path, dir string) string {
	if rest, ok := strings.CutPrefix(path, dir+"/"); ok {
		return filepath.Join(helper.InstallDir, rest)
	}
	return path
}

func (m Migration) helperPath() string { return filepath.Join(filepath.Dir(m.Settings), "helper.json") }

// settings reads the settings file as it is, without the checks LoadSettings makes of a
// running gateway's.
func (m Migration) settings() (Settings, error) {
	var s Settings
	data, err := m.Files.ReadFile(m.Settings)
	if err == nil {
		err = json.Unmarshal(data, &s)
	}
	return s, err
}

func (m Migration) helperConfig() (helper.Config, error) {
	var h helper.Config
	data, err := m.Files.ReadFile(m.helperPath())
	if err == nil {
		err = json.Unmarshal(data, &h)
	}
	return h, err
}

func (m Migration) write(path string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	return m.Files.WriteFile(path, append(data, '\n'))
}
