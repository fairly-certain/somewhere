package runtimecli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/workvpn/helper"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn/native"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn/placement"
)

// The rename step of the native placement moves a gateway from the names it was first
// tried out with to the final ones (native/migrate.go): it stops the first LaunchAgent,
// moves the node's state into vpn-native, renames the node forge-gateway, starts the
// gateway under dev.fairlycertain.somewhere.vpn-native and waits for it to join with the same tailnet
// address. A changed address is the split DNS and resolver guards steps' to rewrite; the
// same address leaves both alone. The root helper's move needs root: forged raises the
// administrator password request and shows the operating system's prompt for it, and a
// terminal runs it with sudo; where neither can, the step names the sudo command. The move
// retires the first helper itself. The profile's client.conf names the keys in the helper's
// folder, so the rename points it at the final folder and the move is due again until the
// install has copied it. It holds once nothing carries an old name.

// legacyNativeAgentLabel is the first native gateway's LaunchAgent.
const legacyNativeAgentLabel = "com.legacy.somewhere-vpn-native"

// renameJoinLimit is how long the rename waits for the renamed node to join, a hypothesis
// like the gateway step's.
const renameJoinLimit = 3 * time.Minute

// legacyAgent is the first native gateway's LaunchAgent, for its removal.
func legacyAgent() launchAgent { return launchAgent{Label: legacyNativeAgentLabel} }

// migration is the rename of the gateway whose settings are at path.
func migration(path string) (native.Migration, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return native.Migration{}, err
	}
	return native.Migration{Home: home, Settings: path, Files: native.OSFiles{}}, nil
}

// renamePending lists what of this gateway still carries an old name, the root helper's
// folder apart.
func renamePending(m native.Migration) ([]string, error) {
	pending, err := m.Pending()
	if err != nil {
		return nil, err
	}
	if plist, _, _, err := legacyAgent().paths(); err == nil && fileExists(plist) {
		pending = append(pending, "the LaunchAgent "+legacyNativeAgentLabel)
	}
	return pending, nil
}

// renameCheck is the rename step's check. A gateway left only with the root helper's move
// does not hold, and its fix is the sudo command that moves the helper.
func (v *vpnOptions) renameCheck(ctx context.Context) stepReading {
	_, path, err := v.loadNativeSettings()
	if err != nil {
		return failed(err)
	}
	m, err := migration(path)
	if err != nil {
		return failed(err)
	}
	where := ""
	if gateway, err := v.gatewayFor(placement.Native); err == nil {
		check, cancel := context.WithTimeout(ctx, 5*time.Second)
		if rules, err := gateway.Rules(check); err == nil && rules.DNSAddress != "" {
			where = " at " + rules.DNSAddress
		}
		cancel()
	}
	return renameReading(m, filepath.Dir(path), where)
}

// renameReading is the rename step's reading of m, whose profile is in profileDir, with
// where the node's tailnet address as the check found it.
func renameReading(m native.Migration, profileDir, where string) stepReading {
	pending, err := renamePending(m)
	if err != nil {
		return failed(err)
	}
	if len(pending) > 0 {
		return lacks("still named the first way: " + strings.Join(pending, ", "))
	}
	if waiting := m.HelperWaiting(); waiting != "" {
		command, err := helperInstallCommand(profileDir)
		if err != nil {
			return failed(err)
		}
		out := lacks(fmt.Sprintf("the node is %s%s, its state in %s; %s until you run %s",
			native.Hostname, where, native.StateDir(m.Home), waiting, command))
		out.Fix = copyAction(command)
		return out
	}
	return holds(fmt.Sprintf("the node is %s%s, its state in %s, the root helper in %s", native.Hostname, where, native.StateDir(m.Home), helper.InstallDir))
}

// helperInstallCommand is the root helper's install command as the person runs it.
func helperInstallCommand(profileDir string) (string, error) {
	argv, err := helperInstall(profileDir)
	if err != nil {
		return "", err
	}
	words := make([]string, len(argv))
	for i, word := range argv {
		// Quote only what the shell would read differently, so the command reads as typed.
		words[i] = word
		if word == "" || strings.ContainsFunc(word, func(r rune) bool { return !plainShellRune(r) }) {
			words[i] = shellQuote(word)
		}
	}
	return "sudo " + strings.Join(words, " "), nil
}

// renameHelperPurpose is what the rename step's root work does and why, for the
// administrator password request.
const renameHelperPurpose = "Forge moves the work VPN's root helper from " + helper.LegacyInstallDir + " to " + helper.InstallDir +
	" and its LaunchDaemon to the final name, with the profile that names the new folder: the helper runs as root to open the VPN tunnel and set its routes."

// errNoRenameRoot is a rename step whose root helper already left its first folder with
// the corrected profile, so nothing of the step needs root and its check reports what does
// not hold.
var errNoRenameRoot = errors.New("nothing of the rename needs root: the root helper and its profile no longer name " + helper.LegacyInstallDir)

// renameRoot is the rename step's root path for forged: the rename's work as the person,
// then the root helper's move as the script the operating system's prompt runs. forged
// runs only this path for a step with root work, so it does the rename first.
func (v *vpnOptions) renameRoot(ctx context.Context, log io.Writer) (rootScript, error) {
	if err := v.rename(ctx, log); err != nil {
		return rootScript{}, err
	}
	m, profileDir, err := v.renameMigration()
	if err != nil {
		return rootScript{}, err
	}
	return renameRootWork(m, profileDir)
}

// renameRootWork is the root helper's move while it still runs from its first folder.
func renameRootWork(m native.Migration, profileDir string) (rootScript, error) {
	if !m.HelperPending() {
		return rootScript{}, errNoRenameRoot
	}
	argv, err := helperInstall(profileDir)
	if err != nil {
		return rootScript{}, err
	}
	return rootWork(renameHelperPurpose, shellCommand(argv...))
}

// renameWithSudo is the rename step's sudo path in a terminal: the rename, then the root
// helper's move with sudo while it still runs from its first folder.
func (v *vpnOptions) renameWithSudo(ctx context.Context, log io.Writer) error {
	if err := v.rename(ctx, log); err != nil {
		return err
	}
	m, profileDir, err := v.renameMigration()
	if err != nil || !m.HelperPending() {
		return err
	}
	return installHelper(ctx, log, profileDir)
}

// renameMigration is the rename of this gateway, with its profile folder as an absolute path.
func (v *vpnOptions) renameMigration() (native.Migration, string, error) {
	_, path, err := v.loadNativeSettings()
	if err != nil {
		return native.Migration{}, "", err
	}
	if path, err = filepath.Abs(path); err != nil {
		return native.Migration{}, "", err
	}
	m, err := migration(path)
	return m, filepath.Dir(path), err
}

// rename is the rename step's work as the person: everything but the root helper's move.
func (v *vpnOptions) rename(ctx context.Context, log io.Writer) error {
	m, _, err := v.renameMigration()
	if err != nil {
		return err
	}
	pending, err := renamePending(m)
	if err != nil || len(pending) == 0 {
		return err
	}
	if len(pending) == 1 && pending[0] == native.ProfilePending {
		// Only the profile's key paths are left; the gateway does not read them, so it keeps running.
		if err := m.Apply(); err != nil {
			return err
		}
		_, _ = fmt.Fprintf(log, "Pointed the profile's client.conf at %s.\n", helper.InstallDir)
		return nil
	}
	before := v.nativeAddress(ctx)
	// The first gateway holds its state until its agent stops.
	if err := legacyAgent().remove(ctx); err != nil {
		return err
	}
	if err := m.Apply(); err != nil {
		return err
	}
	if _, err := v.installNativeAgent(ctx); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(log, "Moved the gateway's state to %s; waiting for %s to join the tailnet.\n", native.StateDir(m.Home), native.Hostname)
	gateway, err := v.gatewayFor(placement.Native)
	if err != nil {
		return err
	}
	deadline := time.Now().Add(renameJoinLimit)
	for {
		ready, _ := nativeGatewayReady(ctx, gateway)
		if ready {
			break
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return errors.New(native.Hostname + " did not join the tailnet; if ~/Library/Logs/forge-vpn-native.log shows a login URL, the renamed node needs a new login, which the person gives there")
		}
		time.Sleep(time.Second)
	}
	switch after := v.nativeAddress(ctx); {
	case before == "" || after == before:
		_, _ = fmt.Fprintf(log, "%s kept its tailnet address %s, so the split DNS and resolver guards stay as they are.\n", native.Hostname, after)
	default:
		_, _ = fmt.Fprintf(log, "%s moved from %s to %s; the split DNS and resolver guards steps send work names to the new address.\n", native.Hostname, before, after)
	}
	return nil
}

// nativeAddress is the native gateway's tailnet address, empty when it does not answer.
func (v *vpnOptions) nativeAddress(ctx context.Context) string {
	gateway, err := v.gatewayFor(placement.Native)
	if err != nil {
		return ""
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	rules, err := gateway.Rules(ctx)
	if err != nil {
		return ""
	}
	return rules.DNSAddress
}

// plainShellRune reports whether the shell reads r as itself in an unquoted word.
func plainShellRune(r rune) bool {
	return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("/._-=:+@", r)
}
