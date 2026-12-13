package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/assets"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/spf13/cobra"
)

var simulatorUDID = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
var simulatorBoot = regexp.MustCompile(`^[a-zA-Z0-9_.:-]{1,128}$`)

func validIOSBinding(e mobileEmulator) bool {
	if e.ID != "sw-ios-sim" || !simulatorUDID.MatchString(e.Serial) || e.ADBPort != 0 || !e.Headless {
		return false
	}
	switch e.State {
	case "ready":
		return simulatorBoot.MatchString(e.BootID)
	case "booting", "degraded", "stopped":
		return e.StreamPort == nil && e.BootID == ""
	default:
		return false
	}
}

func iosHostError(provider string) error {
	return clierror.New("SW_MOBILE_IOS_HOST", provider+" requires a current Apple/macOS provider for iOS. Choose a local Mac instance or an enrolled Mac peer name.")
}

func (f mobileUpFlags) validateIOSPlan() error {
	if !mobileProfile.MatchString(f.provider) {
		return iosHostError(f.provider)
	}
	// A dry run can't resolve custom instance names or peer aliases.
	kind, _, _ := strings.Cut(strings.ToLower(f.provider), "-")
	switch kind {
	case "boat", "gcp", "firecracker", "docker", "podman", "linux", "kvm", "daytona", "modal", "vercel", "e2b", "direct", "aws", "azure", "exe":
		return iosHostError(f.provider)
	}
	if f.count != 1 || f.apk != "" || f.build != "" || f.branch != "" || f.branches != "" || f.repoDir != "" {
		return clierror.New("SW_USAGE", "iOS starts one Simulator per Mac user. Android sandbox, source and APK options are unavailable.")
	}
	return nil
}

// Apple machines run Linux. CoreSimulator belongs to the provider host.
// Resolve the local instance or an explicitly named enrolled peer, retaining
// the daemon owner across refresh and teardown even if a name is reused.
func (m mobileCLI) iosHost(cmd *cobra.Command, s *mobileSession, start, allowPayg bool) (bool, error) {
	access, err := m.daemon.open(cmd)
	if err != nil {
		return false, err
	}
	ctx := cmd.Context()
	self, err := access.client.authority(ctx)
	if err != nil {
		return false, err
	}
	providers, err := access.client.view(ctx, viewProviders)
	if err != nil {
		return false, err
	}
	var peers map[string]string
	var owner string
	for _, raw := range providers.Rows {
		var env struct {
			Current   contract.ProviderRow `json:"current"`
			Owner     string               `json:"owner"`
			Source    string               `json:"source"`
			Freshness string               `json:"owner_freshness"`
			Reachable *bool                `json:"reachable"`
		}
		if err := json.Unmarshal(raw, &env); err != nil {
			return false, err
		}
		row := env.Current
		if row.Kind != "apple" && row.Kind != "macos" {
			continue
		}
		if env.Owner == "" && !strings.Contains(env.Source, "/") {
			env.Owner = self
		}
		if env.Owner == self {
			if row.Instance != s.Provider {
				continue
			}
		} else {
			if peers == nil {
				peers = peerDisplayNames(ctx, access.client)
			}
			if env.Owner == "" || peers[env.Owner] != s.Provider {
				continue
			}
		}
		if owner != "" || (env.Freshness != "" && env.Freshness != "current") || (env.Reachable != nil && !*env.Reachable) || row.Health != contract.ProviderRowHealthOk {
			return false, iosHostError(s.Provider)
		}
		if start {
			if err := checkMobileCapacity(row, allowPayg); err != nil {
				return false, err
			}
		}
		owner = env.Owner
	}
	if owner == "" {
		return false, iosHostError(s.Provider)
	}
	if !start && s.IOSOwner != owner {
		return false, clierror.New("SW_MOBILE_BINDING", "Mac owner changed for "+s.Target)
	}
	s.IOSOwner = owner
	return owner != self, nil
}

func (m mobileCLI) runIOS(cmd *cobra.Command, s *mobileSession, action string, allowPayg bool) (mobileEmulator, error) {
	remote, err := m.iosHost(cmd, s, action == "start", allowPayg)
	if err != nil {
		return mobileEmulator{}, err
	}
	script, err := assets.ProvisionBundle.ReadFile("provision/guest/sw-ios-sim.sh")
	if err != nil {
		return mobileEmulator{}, err
	}
	old := s.Emulators[0]
	args := []string{"-s", "--", action}
	if action == "stop" {
		args = append(args, old.Serial, old.BootID)
	}
	run := runner.Command{Name: "/bin/bash", Args: args, Stdin: bytes.NewReader(script), Env: map[string]string{"SW_IOS_SESSION": s.Target}}
	if remote {
		// Only a user-selected, enrolled name may be an SSH destination.
		// Require an existing host key and keep input on stdin.
		line := "SW_IOS_SESSION=" + shellQuote(s.Target) + " /bin/bash"
		for _, arg := range args {
			line += " " + shellQuote(arg)
		}
		run.Name = "ssh"
		run.Args = []string{"-T", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "ForwardAgent=no", "--", s.Provider, line}
	}
	ctx, cancel := context.WithTimeout(cmd.Context(), 5*time.Minute)
	defer cancel()
	result, err := m.runner.Run(ctx, run)
	if err != nil {
		return mobileEmulator{}, fmt.Errorf("sw-ios-sim.sh %s on %s: %w %s", action, s.Provider, err, strings.TrimSpace(string(result.Stderr)))
	}
	e, err := decodeMobile(string(result.Stdout), s.Target, action, "ios")
	if err != nil {
		return e, err
	}
	if action != "start" && (old.Serial != e.Serial || (e.BootID != "" && old.BootID != e.BootID)) {
		return e, clierror.New("SW_MOBILE_BINDING", "iOS Simulator identity or boot changed for "+s.Target)
	}
	return e, nil
}

func (m mobileCLI) startIOS(cmd *cobra.Command, res mobileResult, allowPayg bool) error {
	s := &res.Sessions[0]
	e, err := m.runIOS(cmd, s, "start", allowPayg)
	if err != nil {
		return err
	}
	s.Emulators[0] = e
	if err = res.save(res.StateFile); err != nil {
		_, cleanup := m.runIOS(cmd, s, "stop", false)
		return errors.Join(err, cleanup)
	}
	return m.render(cmd, res)
}
