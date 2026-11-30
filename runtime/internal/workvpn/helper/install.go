package helper

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

// DaemonLabel is the helper's LaunchDaemon, which starts it at boot.
const DaemonLabel = "dev.fairlycertain.somewhere.vpn-helper"

// DaemonPlist and DaemonLog are where the LaunchDaemon and its output live.
const (
	DaemonPlist = "/Library/LaunchDaemons/" + DaemonLabel + ".plist"
	DaemonLog   = "/Library/Logs/sw-vpn-helper.log"
)

// InstallDir is the root-owned folder the helper, OpenVPN and the profile are installed in.
const InstallDir = "/usr/local/libexec/sw-vpn"

// The first native gateway's helper ran from another folder under another label. An
// install retires it: it unloads that LaunchDaemon before loading this one, and removes
// its folder once this one answers, so the old helper serves until the new one takes over.
const (
	legacyLabel = "com.legacy.somewhere-vpn-helper"
	// LegacyPlist is the first helper's LaunchDaemon.
	LegacyPlist = "/Library/LaunchDaemons/" + legacyLabel + ".plist"
	// LegacyInstallDir is the folder the first helper ran from.
	LegacyInstallDir = "/usr/local/libexec/forge-vpn-spike"
)

// profileFiles are the files of the OpenVPN profile, besides helper.json. Nothing else
// from the person's folder is copied.
var profileFiles = map[string]os.FileMode{"client.conf": 0o600, "ca.crt": 0o600, "cert.crt": 0o600, "key.key": 0o600, "ta.key": 0o600}

// ProfileFileDirectives are the client.conf directives that name a file OpenVPN reads.
var ProfileFileDirectives = []string{"ca", "cert", "key", "tls-auth", "tls-crypt"}

// CheckProfile refuses a client.conf whose file directives name a folder other than
// InstallDir, so the installed OpenVPN reads only the keys installed beside it. A relative
// path, or a file given inline as <ca>...</ca>, is accepted.
func CheckProfile(conf []byte) error {
	number := 0
	for line := range strings.Lines(string(conf)) {
		number++
		fields := strings.Fields(line)
		if len(fields) < 2 || !slices.Contains(ProfileFileDirectives, fields[0]) || !filepath.IsAbs(fields[1]) {
			continue
		}
		if dir := filepath.Dir(filepath.Clean(fields[1])); dir != InstallDir {
			return fmt.Errorf("client.conf line %d (%s) names %s; its files must be in %s", number, strings.TrimSpace(line), dir, InstallDir)
		}
	}
	return nil
}

// Installation copies the helper, OpenVPN and the profile into the root-owned folder
// that helper.json names, and loads the LaunchDaemon. It runs as root, once, from
// forge vpn setup.
type Installation struct {
	// From is the person's profile folder, with helper.json, client.conf and the keys.
	From string
	// Helper is this binary. OpenVPN, when set, replaces the installed openvpn.
	Helper, OpenVPN string
	Run             runner.Runner
}

// Plan reads helper.json from the profile folder and returns the configuration and the
// folder it installs into, refusing paths outside Forge's folders in helper.json and
// client.conf.
func (i Installation) Plan() (Config, string, error) {
	data, err := os.ReadFile(filepath.Join(i.From, "helper.json"))
	if err != nil {
		return Config{}, "", err
	}
	c := Config{Socket: DefaultSocket}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&c); err != nil {
		return Config{}, "", fmt.Errorf("invalid helper configuration: %w", err)
	}
	if err := c.Validate(); err != nil {
		return Config{}, "", err
	}
	dir := filepath.Dir(c.Profile)
	switch {
	case dir != InstallDir:
		// root writes only in Forge's own folder, whatever helper.json says.
		return Config{}, "", fmt.Errorf("helper.json installs into %s; it must be %s", dir, InstallDir)
	case c.OpenVPN != filepath.Join(dir, "openvpn") || c.Profile != filepath.Join(dir, "client.conf"):
		return Config{}, "", fmt.Errorf("helper.json must name openvpn and client.conf in %s", dir)
	}
	conf, err := os.ReadFile(filepath.Join(i.From, "client.conf"))
	if err != nil {
		return Config{}, "", err
	}
	if err := CheckProfile(conf); err != nil {
		return Config{}, "", err
	}
	return c, dir, nil
}

// Install copies the files root-owned, then loads the LaunchDaemon in place of any
// earlier one and waits for the helper to answer.
func (i Installation) Install(ctx context.Context) (string, error) {
	if runtime.GOOS != "darwin" {
		return "", errors.New("the helper's LaunchDaemon is macOS only")
	}
	if os.Geteuid() != 0 {
		return "", errors.New("install must run as root: sudo sw-vpn-helper install")
	}
	c, dir, err := i.Plan()
	if err != nil {
		return "", err
	}
	if i.OpenVPN == "" {
		if _, err := os.Stat(c.OpenVPN); err != nil {
			return "", fmt.Errorf("no OpenVPN in %s; pass the bundled build (make openvpn): %w", dir, err)
		}
	}
	legacy := i.loadedAs(ctx, legacyLabel)
	if _, err := Call(ctx, c.Socket, CommandStatus); err == nil && !legacy && !i.loadedAs(ctx, DaemonLabel) {
		return "", errors.New("a helper started by hand is running; stop it with Ctrl-C first")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		return "", err
	}
	type source struct {
		from string
		mode os.FileMode
	}
	copies := map[string]source{"sw-vpn-helper": {i.Helper, 0o755}, "helper.json": {filepath.Join(i.From, "helper.json"), 0o644}}
	if i.OpenVPN != "" {
		copies["openvpn"] = source{i.OpenVPN, 0o755}
	}
	for name, mode := range profileFiles {
		copies[name] = source{filepath.Join(i.From, name), mode}
	}
	for name, file := range copies {
		info, err := os.Lstat(file.from)
		if err != nil {
			return "", err
		}
		if !info.Mode().IsRegular() {
			return "", fmt.Errorf("%s is not a regular file", file.from)
		}
		data, err := os.ReadFile(file.from)
		if err != nil {
			return "", err
		}
		if err := atomicfile.Write(filepath.Join(dir, name), data, file.mode, 0o755); err != nil {
			return "", err
		}
	}
	config := filepath.Join(dir, "helper.json")
	if _, err := LoadConfig(config); err != nil {
		return "", err
	}
	if err := atomicfile.Write(DaemonPlist, []byte(daemonDocument(filepath.Join(dir, "sw-vpn-helper"), config)), 0o644, 0o755); err != nil {
		return "", err
	}
	if err := removeIfPresent(LegacyPlist); err != nil {
		return "", err
	}
	labels := []string{DaemonLabel}
	if legacy {
		// The old helper hands over the socket; OpenVPN stops with it.
		labels = append(labels, legacyLabel)
	}
	if err := newReload(i.Run, DaemonPlist, labels...).apply(ctx); err != nil {
		return "", err
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := Call(ctx, c.Socket, CommandStatus); err == nil {
			return dir, os.RemoveAll(LegacyInstallDir)
		}
		if time.Now().After(deadline) {
			return "", fmt.Errorf("the helper did not answer; see %s", DaemonLog)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func (i Installation) loadedAs(ctx context.Context, label string) bool {
	_, err := i.Run.Run(ctx, runner.Command{Name: "/bin/launchctl", Args: []string{"print", "system/" + label}, DiscardOutput: true})
	return err == nil
}

func removeIfPresent(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// Uninstall unloads the LaunchDaemon, which stops OpenVPN, and removes it, its log and
// the folder it ran from, and the first helper's the same way. It leaves the person's
// profile folder alone.
func Uninstall(ctx context.Context, run runner.Runner) error {
	if os.Geteuid() != 0 {
		return errors.New("uninstall must run as root: sudo sw-vpn-helper uninstall")
	}
	for _, label := range []string{DaemonLabel, legacyLabel} {
		_, _ = run.Run(ctx, runner.Command{Name: "/bin/launchctl", Args: []string{"bootout", "system/" + label}, DiscardOutput: true})
	}
	for _, path := range []string{DaemonPlist, LegacyPlist, DaemonLog} {
		if err := removeIfPresent(path); err != nil {
			return err
		}
	}
	return errors.Join(os.RemoveAll(InstallDir), os.RemoveAll(LegacyInstallDir))
}

// daemonDocument is the LaunchDaemon's property list. The paths come from Plan, which
// admits no characters that need escaping.
func daemonDocument(binary, config string) string {
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>%s</string>
	<key>ProgramArguments</key>
	<array>
		<string>%s</string>
		<string>serve</string>
		<string>%s</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>ThrottleInterval</key>
	<integer>10</integer>
	<key>StandardOutPath</key>
	<string>%s</string>
	<key>StandardErrorPath</key>
	<string>%s</string>
</dict>
</plist>
`, DaemonLabel, binary, config, DaemonLog, DaemonLog)
}
