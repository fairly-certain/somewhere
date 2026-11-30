package runtimecli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract/problems"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/version"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn/helper"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn/native"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn/placement"
)

func init() {
	for id, title := range map[string]string{
		"aws":       "AWS",
		"gcloud":    "Google Cloud",
		"github":    "GitHub",
		"gitlab":    "GitLab",
		"jenkins":   "Jenkins",
		"tailscale": "Tailscale",
		"youtrack":  "YouTrack",
	} {
		if _, exists := problems.AccountTitles[id]; !exists {
			problems.AccountTitles[id] = title
		}
	}
}

// setupStep is one prerequisite of a placement: a check, and a fix when Forge can make
// it hold by itself.
type setupStep struct {
	name string
	// check reports whether the step holds, with a short detail either way, and the fix a
	// failure's error names, such as a login.
	check func(ctx context.Context) stepReading
	// fix makes the step hold. It is nil when only the person can, as hint says.
	fix  func(ctx context.Context) error
	hint string
	// command is what the person runs when Forge has no fix, as the readiness View offers
	// it to copy.
	command string
	// root plans a step that needs root as the script forged runs through the operating
	// system's prompt; fix is then its sudo path in a terminal.
	root func(ctx context.Context) (rootScript, error)
}

// stepReading is one run of a setup step's check: whether the step holds and its state in
// a phrase. Fix, when set, is the fix for this reading in place of the step's own, as a
// cloud gateway that cannot be read because the Google Cloud login expired is fixed by
// logging in. forge host runtime vpn check prints it for forged.
type stepReading struct {
	Holds  bool
	Detail string
	Fix    *kernel.Action
}

// rootScript is what a step does as root: the local user whose administrator password the
// prompt asks for, what is installed and why, and the shell script that does it, which forge
// vpn setup --privileged runs under sudo.
type rootScript struct {
	Account string
	Purpose string
	Script  string
}

// holds and lacks are a check's reading of a step that holds or does not, with its detail.
func holds(detail string) stepReading {
	return stepReading{Holds: true, Detail: detail}
}
func lacks(detail string) stepReading { return stepReading{Detail: detail} }

// reading is a check's reading from a (holds, detail) pair.
func reading(ok bool, detail string) stepReading {
	return stepReading{Holds: ok, Detail: detail}
}

// failed is the reading of a step whose check failed with err: its message, and the login
// or settings its error suggests as the fix, which a copied command never replaces.
func failed(err error) stepReading {
	out := lacks(problems.Message(err))
	if detail := problems.Detail(err); detail.Actions != nil {
		for _, action := range *detail.Actions {
			if action.Kind == contract.ErrorActionKindLogin || action.Kind == contract.ErrorActionKindSettings {
				fix := kernel.Action{Kind: kernel.ActionKind(action.Kind), Title: action.Title}
				if action.Account != nil {
					fix.Account = *action.Account
				}
				if action.Args != nil {
					fix.Args = *action.Args
				}
				out.Fix = &fix
				break
			}
		}
	}
	return out
}

// setupSteps lists what a placement needs: its own preparation, then what makes it the
// gateway this computer and the tailnet use. It is the one place that chooses by placement.
// What a fix prints for the person goes to log.
func (v *vpnOptions) setupSteps(log io.Writer, name placement.Name) ([]setupStep, error) {
	gateway, err := v.gatewayFor(name)
	if err != nil && name != placement.Native {
		return nil, err
	}
	var steps []setupStep
	switch name {
	case placement.Native:
		steps = v.nativeSteps(log)
	case placement.Remote:
		steps = v.remoteSteps(gateway)
	case placement.Local:
		return nil, placement.Unavailable(name)
	}
	return append(steps, v.activeSteps(log, name)...), nil
}

// runSteps prints each step. With fix, it repairs a failed step and checks it again,
// and stops at the first step it cannot make hold, since later steps build on it.
func runSteps(ctx context.Context, out io.Writer, steps []setupStep, fix bool) error {
	for _, step := range steps {
		r := step.check(ctx)
		ok, detail := r.Holds, r.Detail
		if !ok && fix && step.fix != nil {
			_, _ = fmt.Fprintf(out, "… %s: %s; fixing\n", step.name, detail)
			if err := step.fix(ctx); err != nil {
				detail = err.Error()
			} else {
				r = step.check(ctx)
				ok, detail = r.Holds, r.Detail
			}
		}
		if ok {
			_, _ = fmt.Fprintf(out, "✓ %s: %s\n", step.name, detail)
			continue
		}
		_, _ = fmt.Fprintf(out, "✗ %s: %s\n", step.name, detail)
		// setup repairs what it can, so only a failed repair needs the step's own hint.
		hint := step.hint
		if !fix && step.fix != nil {
			hint = "forge vpn setup"
		}
		if hint != "" {
			_, _ = fmt.Fprintf(out, "  fix: %s\n", hint)
		}
		if fix {
			return fmt.Errorf("setup stopped at %s", step.name)
		}
	}
	return nil
}

// nativeSteps prepare a gateway on this Mac: its profile, the root helper, the
// gateway's LaunchAgent, and the gateway answering.
func (v *vpnOptions) nativeSteps(log io.Writer) []setupStep {
	settings := func() (string, error) {
		_, path, err := v.loadNativeSettings()
		return path, err
	}
	return []setupStep{
		{
			name: "profile",
			check: func(context.Context) stepReading {
				path, err := settings()
				if err != nil {
					return failed(err)
				}
				return holds(filepath.Dir(path))
			},
			fix: func(ctx context.Context) error {
				dir, err := v.nativeProfileDir()
				if err != nil {
					return err
				}
				_, err = v.copyNativeProfile(ctx, dir, helper.InstallDir)
				return err
			},
			hint: "forge vpn native profile DIR copies it from the cloud gateway, which must be running",
		},
		{
			name:  "rename",
			check: v.renameCheck,
			fix:   func(ctx context.Context) error { return v.renameWithSudo(ctx, log) },
			hint:  "forge vpn setup moves the gateway to its final names; the root helper's move is the sudo command the step names",
			root:  func(ctx context.Context) (rootScript, error) { return v.renameRoot(ctx, log) },
		},
		{
			name:  "root helper",
			check: func(ctx context.Context) stepReading { return reading(v.helperInstalled(ctx)) },
			fix: func(ctx context.Context) error {
				path, err := settings()
				if err != nil {
					return err
				}
				return installHelper(ctx, log, filepath.Dir(path))
			},
			hint: "sudo sw-vpn-helper install --from PROFILE_DIR",
			root: func(context.Context) (rootScript, error) {
				path, err := settings()
				if err != nil {
					return rootScript{}, err
				}
				argv, err := helperInstall(filepath.Dir(path))
				if err != nil {
					return rootScript{}, err
				}
				return rootWork("Forge installs the work VPN's root helper in /usr/local/libexec/forge-vpn with a LaunchDaemon in /Library/LaunchDaemons, which starts it at boot: the native gateway needs root to open the VPN tunnel and set its routes.",
					shellCommand(argv...))
			},
		},
		{
			name: "gateway agent",
			check: func(ctx context.Context) stepReading {
				path, err := settings()
				if err == nil {
					path, err = filepath.Abs(path)
				}
				if err != nil {
					return failed(err)
				}
				return reading(nativeAgentInstalled(ctx, path))
			},
			fix: func(ctx context.Context) error {
				_, err := v.installNativeAgent(ctx)
				return err
			},
			hint: "forge vpn native agent",
		},
		{
			name: "gateway",
			check: func(ctx context.Context) stepReading {
				gateway, err := v.gatewayFor(placement.Native)
				if err != nil {
					return failed(err)
				}
				return reading(nativeGatewayReady(ctx, gateway))
			},
			fix: func(ctx context.Context) error {
				gateway, err := v.gatewayFor(placement.Native)
				if err != nil {
					return err
				}
				if err := gateway.Ensure(ctx); err != nil {
					return err
				}
				// The node joins the tailnet after the control socket answers, and the first
				// time macOS may hold it at a permission prompt until the person answers.
				_, _ = fmt.Fprintln(log, "Waiting for the gateway to join the tailnet; accept any macOS permission prompt for forge.")
				deadline := time.Now().Add(3 * time.Minute)
				for {
					ready, detail := nativeGatewayReady(ctx, gateway)
					if ready {
						return nil
					}
					if time.Now().After(deadline) || ctx.Err() != nil {
						return errors.New(detail)
					}
					time.Sleep(time.Second)
				}
			},
			hint: "forge vpn setup starts it; its log is ~/Library/Logs/forge-vpn-native.log",
		},
	}
}

// remoteSteps check the cloud gateway. Starting its machine costs money, so they never do.
func (v *vpnOptions) remoteSteps(gateway placement.Gateway) []setupStep {
	return []setupStep{
		{
			name: "cloud machine",
			check: func(ctx context.Context) stepReading {
				status, err := gateway.Status(ctx)
				if err != nil {
					return failed(err)
				}
				if status.Infrastructure.State != "running" {
					return lacks(string(status.Infrastructure.State))
				}
				return holds("running in " + status.Infrastructure.Zone)
			},
			hint: "forge vpn up starts it from its retained disk", command: "forge vpn up",
		},
		{
			name: "gateway",
			check: func(ctx context.Context) stepReading {
				ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
				defer cancel()
				response, err := gateway.Control(ctx, workvpn.Request{Protocol: workvpn.Protocol, Action: "status"})
				if err != nil {
					return failed(err)
				}
				return holds("answers; VPN " + response.Status.State)
			},
			hint: "forge vpn status shows the machine and its health", command: "forge vpn status",
		},
	}
}

// activeSteps make the placement the gateway in use: vpn.placement, the tailnet's
// split DNS and this Mac's resolver guards. Each is checked against the gateway's own
// rules, whose DNS address is where clients must send work names.
func (v *vpnOptions) activeSteps(log io.Writer, name placement.Name) []setupStep {
	// The rules are read once they are complete; a failed read is tried again by the
	// next check, because a gateway that is still starting answers later.
	var mu sync.Mutex
	var rules *workvpn.Rules
	gatewayRules := func(ctx context.Context) (workvpn.Rules, error) {
		mu.Lock()
		defer mu.Unlock()
		if rules != nil {
			return *rules, nil
		}
		gateway, err := v.gatewayFor(name)
		if err != nil {
			return workvpn.Rules{}, err
		}
		ctx, cancel := context.WithTimeout(ctx, time.Minute)
		defer cancel()
		read, err := gateway.Rules(ctx)
		if err != nil {
			return workvpn.Rules{}, err
		}
		if read.DNSAddress == "" {
			return workvpn.Rules{}, errors.New("the gateway has not joined the tailnet yet")
		}
		rules = &read
		return read, nil
	}
	steps := []setupStep{
		{
			name: "placement",
			check: func(context.Context) stepReading {
				current, err := placement.Parse(v.options.config.VPN.Placement)
				if err != nil {
					return failed(err)
				}
				if current != name {
					return lacks(fmt.Sprintf("vpn.placement is %s", current))
				}
				return holds(string(name))
			},
			fix: func(context.Context) error {
				home, err := os.UserHomeDir()
				if err != nil {
					return err
				}
				if err := config.SetVPNPlacement(config.GlobalPath(home), string(name)); err != nil {
					return err
				}
				if env := os.Getenv("SOMEWHERE_VPN_PLACEMENT"); env != "" && env != string(name) {
					return fmt.Errorf("SOMEWHERE_VPN_PLACEMENT=%s overrides forge.yaml; unset it", env)
				}
				v.options.config.VPN.Placement = string(name)
				return nil
			},
		},
	}
	if name != placement.Native || v.shareOnTailnet() {
		steps = append(steps, setupStep{
			name: "split DNS",
			check: func(ctx context.Context) stepReading {
				rules, err := gatewayRules(ctx)
				if err != nil {
					return failed(err)
				}
				api, err := loadNativeOAuthClient(ctx, runner.ExecRunner{}, errNoNativeOAuth)
				if err != nil {
					return failed(err)
				}
				current, err := api.SplitDNS(ctx)
				if err != nil {
					return failed(err)
				}
				var elsewhere []string
				for _, domain := range rules.ProxyDomains {
					if !slices.Equal(current[domain], []string{rules.DNSAddress}) {
						elsewhere = append(elsewhere, domain)
					}
				}
				if len(elsewhere) > 0 {
					return lacks(strings.Join(elsewhere, ", ") + " not sent to " + rules.DNSAddress)
				}
				return holds("work names go to " + rules.DNSAddress)
			},
			fix: func(ctx context.Context) error {
				rules, err := gatewayRules(ctx)
				if err != nil {
					return err
				}
				api, err := loadNativeOAuthClient(ctx, runner.ExecRunner{}, errNoNativeOAuth)
				if err != nil {
					return err
				}
				domains := map[string][]string{}
				for _, domain := range rules.ProxyDomains {
					domains[domain] = []string{rules.DNSAddress}
				}
				return api.SetSplitDNS(ctx, domains)
			},
			hint: "forge vpn native oauth stores a Tailscale OAuth client with DNS write; or set split DNS in the Tailscale admin console",
		})
	}
	if runtime.GOOS != "darwin" || v.guardScope() == "off" {
		return steps
	}
	return append(steps, setupStep{
		name: "resolver guards",
		check: func(ctx context.Context) stepReading {
			rules, err := gatewayRules(ctx)
			if err != nil {
				return failed(err)
			}
			files, err := guardFilesForScope(rules, nil, v.guardScope())
			if err != nil {
				return failed(err)
			}
			if differ := guardsDiffer(files); len(differ) > 0 {
				return lacks(strings.Join(differ, ", ") + " not guarded for " + rules.DNSAddress)
			}
			return holds("this Mac sends work names to " + rules.DNSAddress)
		},
		fix: func(ctx context.Context) error {
			rules, err := gatewayRules(ctx)
			if err != nil {
				return err
			}
			files, err := guardFilesForScope(rules, nil, v.guardScope())
			if err != nil {
				return err
			}
			return writeGuards(ctx, io.Discard, log, files, rules.DNSAddress, false)
		},
		hint: "forge vpn client guard",
		root: func(ctx context.Context) (rootScript, error) {
			rules, err := gatewayRules(ctx)
			if err != nil {
				return rootScript{}, err
			}
			files, err := guardFilesForScope(rules, nil, v.guardScope())
			if err != nil {
				return rootScript{}, err
			}
			script, err := guardScript(files, rules.DNSAddress)
			if err != nil {
				return rootScript{}, err
			}
			names := slices.Sorted(maps.Keys(files))
			return rootWork("Forge writes resolver guards in /etc/resolver for "+strings.Join(names, ", ")+", so this Mac sends work names to the gateway at "+rules.DNSAddress+" and they fail rather than leak when it is unreachable; /etc/resolver belongs to root.", script)
		},
	})
}

// nativeProfileDir is where forge vpn setup keeps the native profile: the folder of
// --native-settings, or the default.
func (v *vpnOptions) nativeProfileDir() (string, error) {
	if v.nativeSettings != "" {
		return filepath.Dir(v.nativeSettings), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return native.ProfileDir(home), nil
}

// helperInstalled reports whether the root helper answers, starts at boot and runs
// this forge's build.
func (v *vpnOptions) helperInstalled(ctx context.Context) (bool, string) {
	settings, _, err := v.loadNativeSettings()
	if err != nil {
		return false, problems.Message(err)
	}
	state, err := helper.Call(ctx, settings.Helper, helper.CommandStatus)
	if err != nil {
		return false, "not running"
	}
	detail := "starts at boot; build " + shortCommit(state.Build)
	if _, err := os.Stat(helper.DaemonPlist); err != nil {
		if _, err := os.Stat(helper.LegacyPlist); err != nil {
			return false, "started by hand; setup installs it to start at boot (stop the hand-started one first)"
		}
		// The rename step names the command that moves it.
		return true, "starts at boot from " + helper.LegacyInstallDir + "; build " + shortCommit(state.Build)
	}
	// A different build with the same protocol still works, and reinstalling stops the
	// work VPN, so setup leaves it; Call already refuses a different protocol.
	if want := version.CurrentBuild().Commit; want != "" && state.Build != want {
		detail += "; this forge is " + shortCommit(want) + ", so reinstall with sudo sw-vpn-helper install --from PROFILE_DIR when the VPN can drop"
	}
	return true, detail
}

// helperInstall is the root helper's install command: sw-vpn-helper from beside this
// forge, from the profile folder, with the bundled OpenVPN when there is one.
func helperInstall(profileDir string) ([]string, error) {
	helperBinary := companion("sw-vpn-helper")
	if helperBinary == "" {
		helperBinary = companion("sw-vpn-helper")
	}
	if helperBinary == "" {
		return nil, errors.New("no sw-vpn-helper beside somewhere or on PATH; make install-local installs it")
	}
	args := []string{helperBinary, "install", "--from", profileDir}
	if openvpn := companion("sw-openvpn"); openvpn != "" {
		args = append(args, "--openvpn", openvpn)
	} else if openvpn := companion("forge-openvpn"); openvpn != "" {
		args = append(args, "--openvpn", openvpn)
	}
	return args, nil
}

// shellQuote quotes one word for /bin/sh.
func shellQuote(word string) string {
	return "'" + strings.ReplaceAll(word, "'", `'\''`) + "'"
}

// shellCommand is argv as one /bin/sh command line.
func shellCommand(argv ...string) string {
	quoted := make([]string, len(argv))
	for i, word := range argv {
		quoted[i] = shellQuote(word)
	}
	return strings.Join(quoted, " ")
}

// errNoAccount is a local user Forge cannot name for the prompt.
var errNoAccount = errors.New("cannot name the local user whose administrator password the step needs")

// rootWork is a step's root work for the local user, whose administrator password the
// operating system's prompt asks for.
func rootWork(purpose, script string) (rootScript, error) {
	account := ""
	if current, err := user.Current(); err == nil {
		account = current.Username
	}
	if account == "" {
		return rootScript{}, errNoAccount
	}
	return rootScript{Account: account, Purpose: purpose, Script: script}, nil
}

// installHelper runs sudo sw-vpn-helper install from beside this forge. sudo asks for
// the password on the terminal; Forge never sees it.
func installHelper(ctx context.Context, log io.Writer, profileDir string) error {
	args, err := helperInstall(profileDir)
	if err != nil {
		return err
	}
	if tty, err := os.Open("/dev/tty"); err != nil {
		return errors.New("sudo needs a terminal for its password; run forge vpn setup in a terminal window") //nolint:gocritic // debt(cause): drops the /dev/tty open error before sudo
	} else {
		_ = tty.Close()
	}
	_, _ = fmt.Fprintln(log, "Installing the root helper; sudo asks for your Mac password.")
	_, err = runner.ExecRunner{}.Run(ctx, runner.Command{Name: "sudo", Args: args, Stdin: os.Stdin, Stdout: log, Stderr: log, Interactive: true})
	return err
}

// companion finds a binary installed with forge: beside the path forge was started
// from, beside the binary that path links to, or on PATH.
func companion(name string) string {
	var dirs []string
	if launcher, err := os.Executable(); err == nil {
		dirs = append(dirs, filepath.Dir(launcher))
	}
	if binary, err := forgeBinary(); err == nil {
		dirs = append(dirs, filepath.Dir(binary))
	}
	for _, dir := range dirs {
		if path := filepath.Join(dir, name); fileExists(path) {
			return path
		}
	}
	if path, err := exec.LookPath(name); err == nil {
		return path
	}
	return ""
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

// nativeAgentInstalled reports whether the gateway's LaunchAgent is loaded and runs this
// forge with these settings.
func nativeAgentInstalled(ctx context.Context, settings string) (bool, string) {
	want, err := nativeAgent("", settings)
	if err != nil {
		return false, problems.Message(err)
	}
	plist, _, domain, err := want.paths()
	if err != nil {
		return false, problems.Message(err)
	}
	data, err := os.ReadFile(plist)
	if err != nil {
		return false, "not installed"
	}
	// Any working forge will do: the app's own and the one on PATH both check this, and
	// neither should replace the other's agent.
	if !strings.Contains(string(data), xmlEscape(settings)) {
		return false, "runs another settings file"
	}
	if binary := agentProgram(string(data)); !filepath.IsAbs(binary) || !executable(binary) {
		return false, "runs a forge that is no longer there"
	}
	if _, err := (runner.ExecRunner{}).Run(ctx, runner.Command{Name: "launchctl", Args: []string{"print", domain + "/" + nativeAgentLabel}, DiscardOutput: true}); err != nil {
		return false, "installed but not loaded"
	}
	return true, "starts at login"
}

// nativeGatewayReady reports whether the native gateway answers and has joined the
// tailnet, which its rules show by carrying its DNS address.
func nativeGatewayReady(ctx context.Context, gateway placement.Gateway) (bool, string) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	response, err := gateway.Control(ctx, workvpn.Request{Protocol: workvpn.Protocol, Action: "status"})
	if err != nil {
		return false, "not running"
	}
	rules, err := gateway.Rules(ctx)
	if err != nil || rules.DNSAddress == "" {
		return false, "running, but not on the tailnet yet; accept any macOS permission prompt for forge"
	}
	return true, "running on this Mac at " + rules.DNSAddress + "; VPN " + response.Status.State
}

// executable reports whether an absolute path names a program that can run.
func executable(path string) bool {
	_, err := exec.LookPath(path)
	return err == nil
}

// agentProgram is the first ProgramArguments entry of a LaunchAgent document.
func agentProgram(document string) string {
	_, rest, found := strings.Cut(document, "<key>ProgramArguments</key>")
	if !found {
		return ""
	}
	_, rest, found = strings.Cut(rest, "<string>")
	if !found {
		return ""
	}
	program, _, _ := strings.Cut(rest, "</string>")
	return strings.NewReplacer("&amp;", "&", "&lt;", "<", "&gt;", ">", "&quot;", `"`).Replace(program)
}
