package runtimecli

import (
	"fmt"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/spf13/cobra"
)

func newRuntimeBaseProbe(options *globalOptions, operation string) *cobra.Command {
	var socket string
	use, short, args := operation, "Read retained clone campaign evidence", cobra.NoArgs
	if operation == "probe-base-verification-boot" {
		use += " BOOT-ID"
		short = "Run fixed SQL and Git clone probes under the retained boot fence"
		args = cobra.ExactArgs(1)
	}
	if operation == "release-base-verification-boot" {
		use += " BOOT-ID"
		short = "Release a checked clone boot after verified native inactivity"
		args = cobra.ExactArgs(1)
	}
	command := &cobra.Command{Use: use, Short: short, Args: args, Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, args []string) error {
		client := machined.NewClient(socket)
		defer client.Close()
		var value any
		var lines []string
		var err error
		switch operation {
		case "base-probes":
			items, e := client.BaseProbes(cmd.Context())
			value, err = items, e
			for _, s := range items {
				lines = append(lines, fmt.Sprintf("%s %s %s boot %s", s.ID, s.Spec.Phase, s.Stage, s.BootID))
			}
		case "base-probe-challenges":
			items, e := client.BaseProbeChallenges(cmd.Context())
			value, err = items, e
			for _, s := range items {
				lines = append(lines, fmt.Sprintf("Plan %s generation %s", s.Challenge.PlanID, s.Challenge.GenerationID))
			}
		case "base-verification-releases":
			items, e := client.BaseVerificationReleases(cmd.Context())
			value, err = items, e
			for _, s := range items {
				lines = append(lines, fmt.Sprintf("%s boot %s probe %s", s.ID, s.BootID, s.ProbeID))
			}
		case "probe-base-verification-boot":
			s, e := client.ProbeBaseVerificationBoot(cmd.Context(), args[0])
			value, err = s, e
			lines = append(lines, fmt.Sprintf("Probe %s: %s %s. Boot remains reserved.", s.ID, s.Spec.Phase, s.Stage))
		case "release-base-verification-boot":
			s, e := client.ReleaseBaseVerificationBoot(cmd.Context(), args[0])
			value, err = s, e
			lines = append(lines, fmt.Sprintf("Released boot %s after checked probe %s. Publication gates remain.", s.BootID, s.ProbeID))
		}
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, value)
		}
		for _, line := range lines {
			if _, err := fmt.Fprintln(cmd.OutOrStdout(), line); err != nil {
				return err
			}
		}
		return nil
	}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime administration socket")
	return command
}
