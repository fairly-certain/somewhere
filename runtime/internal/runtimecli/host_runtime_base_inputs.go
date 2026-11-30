package runtimecli

import (
	"errors"
	"fmt"
	"path/filepath"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/runtime/internal/baseinputs"
	"github.com/fairly-certain/somewhere/runtime/internal/gitmirror"
	"github.com/spf13/cobra"
)

func newRuntimeBaseInputs(options *globalOptions, inspect bool) *cobra.Command {
	var directory, approved, delivery string
	var gitlab bool
	use, short := "prepare-base-inputs [SOURCE-ROOT]", "Capture pinned repository commits and provisioning inputs without embedding credentials"
	if inspect {
		use, short = "verify-base-inputs DIRECTORY", "Check a self-contained application input set without contacting GitLab or starting machines"
	}
	command := &cobra.Command{Use: use, Short: short, Args: func(cmd *cobra.Command, args []string) error {
		if !inspect && gitlab {
			return cobra.NoArgs(cmd, args)
		}
		return cobra.ExactArgs(1)(cmd, args)
	}, RunE: func(cmd *cobra.Command, args []string) error {
		var item baseinputs.Checked
		var err error
		var selected string
		if len(args) != 0 {
			selected, err = filepath.Abs(args[0])
			if err != nil {
				return err
			}
		}
		if inspect {
			item, err = baseinputs.Verify(cmd.Context(), selected, approved)
		} else {
			destination, pathErr := filepath.Abs(directory)
			if pathErr != nil {
				return pathErr
			}
			if gitlab {
				home, homeErr := hostHome()
				if homeErr != nil {
					return homeErr
				}
				chosen, deliveryErr := baseinputs.ParseDelivery(delivery)
				if deliveryErr != nil {
					return deliveryErr
				}
				mirror := ""
				if chosen == baseinputs.DeliverMirror {
					if options.config.Firecracker.HostAddress == "" {
						return fmt.Errorf("mirror delivery needs firecracker.host_address, the bridge address the mirror service listens on; or use --input-delivery %s", baseinputs.DeliverBundles)
					}
					mirror = baseinputs.MirrorURL(options.config.Firecracker.HostAddress)
				}
				item, err = baseinputs.CaptureGitLab(cmd.Context(), gitmirror.DefaultStore(home, options.config.GitLab.SSHBaseURL), destination, chosen, mirror)
			} else if delivery != string(baseinputs.DeliverBundles) && cmd.Flags().Changed("input-delivery") {
				return errors.New("inputs captured from local checkouts deliver by bundles only")
			} else {
				item, err = baseinputs.Capture(cmd.Context(), selected, destination, options.config.GitLab.SSHBaseURL)
			}
		}
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, item)
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "Checked application inputs %s: %d repositories, %d bytes. Database preparation and base verification remain separate.\n", item.ManifestSHA256, len(item.Plan.Repositories), item.TotalBytes)
		return err
	}}
	if inspect {
		command.Annotations = map[string]string{skipConfigAnnotation: "true"}
		command.Flags().StringVar(&approved, "sha256", "", "Approved input manifest SHA-256")
		_ = command.MarkFlagRequired("sha256")
	} else {
		command.Flags().BoolVar(&gitlab, "gitlab", false, "Refresh the host Git mirrors from GitLab and capture their default commits, without local application checkouts")
		command.Flags().StringVar(&delivery, "input-delivery", string(baseinputs.DeliverMirror), "With --gitlab: mirror (the builder fetches the pinned commits from the host mirror service) or bundles (capture full-history bundles, when the mirror service is down)")
		command.Flags().StringVar(&directory, "directory", "", "Private capture directory; retry retains its pinned input plan")
		_ = command.MarkFlagRequired("directory")
	}
	return command
}
