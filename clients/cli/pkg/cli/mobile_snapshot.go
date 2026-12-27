package cli

import (
	"errors"
	"fmt"
	"os"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/assets"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
)

type mobileSnapshot struct {
	Instance      string   `json:"instance" yaml:"instance"`
	BaseInstance  string   `json:"base_instance" yaml:"base_instance"`
	TempTarget    string   `json:"temp_target" yaml:"temp_target"`
	Checkpoint    string   `json:"checkpoint,omitempty" yaml:"checkpoint,omitempty"`
	NewSnapshot   string   `json:"new_snapshot,omitempty" yaml:"new_snapshot,omitempty"`
	Steps         []string `json:"steps" yaml:"steps"`
	DryRun        bool     `json:"dry_run" yaml:"dry_run"`
	TempDestroyed bool     `json:"temp_destroyed" yaml:"temp_destroyed"`
}

func (m mobileCLI) snapshotCommand() *cobra.Command {
	var res mobileSnapshot
	var allowPayg bool
	var bridgePath string
	cmd := &cobra.Command{
		Use: "snapshot", Short: "Build an Android 15 image and print its capture ID without editing config",
		Long: "Use a clean disposable x86_64 Debian/Ubuntu base with KVM and root or passwordless sudo. Running this command accepts the Android SDK licences on the builder. The image contains no checkout or booted device.",
		Args: cobra.NoArgs, Annotations: devCommandAnnotations(), RunE: func(cmd *cobra.Command, _ []string) error {
			for _, instance := range []string{res.Instance, res.BaseInstance} {
				if err := validateMobileProvider(instance); err != nil {
					return err
				}
			}
			res.TempTarget = res.BaseInstance + "/android-snapshot-" + randomUploadNonce()
			res.Steps = []string{
				"machine.create.v1 " + res.TempTarget + " without credentials",
				"Check /dev/kvm and install Android SDK 35, x86_64 emulator, scrcpy-server and agent-device",
				"Create sw-android-15 with Quick Boot and seal a clean guest",
				"machine.stop.v1 and machine.checkpoint.v1",
				"machine.checkpoint.read.v1 to resolve the provider capture",
				"machine.delete.v1 " + res.TempTarget,
				"Report the capture for " + res.Instance + " (configuration unchanged)",
			}
			if bridgePath != "" {
				res.Steps[1] += " with sw-emu-bridge"
			}
			var err error
			if !res.DryRun {
				var bridge []byte
				if bridgePath != "" {
					bridge, err = os.ReadFile(bridgePath)
					if err != nil {
						return fmt.Errorf("read sw-emu-bridge: %w", err)
					}
					if len(bridge) == 0 {
						return clierror.New("SW_MOBILE_SNAPSHOT", "empty sw-emu-bridge binary")
					}
				}
				if err = m.preflight(cmd, res.BaseInstance, allowPayg); err != nil {
					return err
				}
				err = m.snapshot(cmd, &res, bridge)
			}
			if structured(m.options.format) {
				return errors.Join(err, encodeOutput(cmd.OutOrStdout(), m.options.format, res))
			}
			if m.options.format != output.Quiet {
				if res.DryRun {
					for i, step := range res.Steps {
						_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%d. %s\n", i+1, step)
					}
				} else {
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "instance=%s checkpoint=%s from=%s temp_target=%s temp_destroyed=%t\n", res.Instance, res.Checkpoint, res.NewSnapshot, res.TempTarget, res.TempDestroyed)
				}
			}
			return err
		}}
	cmd.Flags().StringVar(&res.Instance, "instance", mobileDefaultProvider, "Android image profile to report")
	cmd.Flags().StringVar(&res.BaseInstance, "base-instance", "boat", "Clean KVM-capable builder profile")
	cmd.Flags().StringVar(&bridgePath, "bridge", "", "Optional Linux x86_64 sw-emu-bridge binary to install for native viewing")
	cmd.Flags().BoolVar(&res.DryRun, "dry-run", false, "Print the plan without contacting swd")
	cmd.Flags().BoolVar(&allowPayg, "allow-payg", false, "Allow a paid or unpriced builder")
	return cmd
}

func (m mobileCLI) snapshot(cmd *cobra.Command, res *mobileSnapshot, bridge []byte) (err error) {
	s := mobileSession{Target: res.TempTarget, Provider: res.BaseInstance}
	if err = m.create(cmd, &s, nil); err != nil {
		return err
	}
	defer func() {
		delErr := m.destroy(cmd, s)
		res.TempDestroyed = delErr == nil
		err = errors.Join(err, delErr)
	}()
	dir := "/tmp/" + randomUploadNonce()
	if len(bridge) != 0 {
		if err = m.upload(cmd, s.Target, dir+"/sw-emu-bridge", bridge); err != nil {
			return err
		}
	}
	for _, name := range []string{"sw-android-provision.sh", "sw-android-emu.sh"} {
		data, readErr := assets.ProvisionBundle.ReadFile("provision/guest/" + name)
		if readErr != nil {
			return readErr
		}
		if err = m.upload(cmd, s.Target, dir+"/"+name, data); err != nil {
			return err
		}
	}
	if _, err = m.exec(cmd, s.Target, "bash", "-c", `set -e
bash "$1/sw-android-provision.sh" --seal-disposable
rm -f "$1/sw-android-provision.sh" "$1/sw-android-emu.sh" "$1/sw-emu-bridge"
rmdir "$1"`, "--", dir); err != nil {
		return err
	}
	args := map[string]any{"machine": s.Target, "instance": s.Provider, "resource_generation": s.Generation}
	if _, err = submitSimpleOperation[map[string]any](cmd, m.daemon, capability.MachineStopV1, args); err != nil {
		return err
	}
	// A successful stop can advance the generation. Keep the immutable identity.
	row, err := m.waitMachine(cmd, s.Target, "stopped")
	if err != nil {
		return err
	}
	if row.Resource.ID != s.ResourceID || row.ExternalID != s.ExternalID || row.Observed != "stopped" {
		return clierror.New("SW_MOBILE_BINDING", fmt.Sprintf("could not confirm the stopped image builder (observed %q)", row.Observed))
	}
	s.Generation = row.Resource.Generation
	args["resource_generation"] = s.Generation
	access, err := m.daemon.open(cmd)
	if err != nil {
		return err
	}
	op, err := submitAndFollowUp(cmd, m.options, access, capability.MachineCheckpointV1, "", false, args)
	if err != nil {
		return err
	}
	res.Checkpoint = op.ID
	type captureResult struct {
		Checkpoint struct {
			Capture string `json:"capture"`
		} `json:"checkpoint"`
	}
	capture, err := submitSimpleOperation[captureResult](cmd, m.daemon, capability.MachineCheckpointReadV1, map[string]any{"checkpoint": op.ID, "instance": s.Provider, "machine": s.Target})
	if err != nil {
		return err
	}
	if capture.Checkpoint.Capture == "" {
		return clierror.New("SW_MOBILE_SNAPSHOT", "sealed checkpoint has no provider capture")
	}
	res.NewSnapshot = capture.Checkpoint.Capture
	return nil
}
