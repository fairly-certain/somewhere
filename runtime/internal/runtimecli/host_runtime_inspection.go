package runtimecli

import (
	"fmt"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/spf13/cobra"
)

func newRuntimeBaseInspection(options *globalOptions, inspect bool) *cobra.Command {
	var socket string
	use, short, args := "inspect-base-verification-boot BOOT-ID", "Run fixed initial clone checks while retaining its writer exclusion", cobra.ExactArgs(1)
	if inspect {
		use, short, args = "base-inspections", "Read initial clone inspection steps and retained receipts", cobra.NoArgs
	}
	command := &cobra.Command{Use: use, Short: short, Args: args, Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, args []string) error {
		client := machined.NewClient(socket)
		defer client.Close()
		if inspect {
			items, err := client.BaseInspections(cmd.Context())
			if err != nil {
				return err
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, items)
			}
			for _, s := range items {
				if _, err := fmt.Fprintf(cmd.OutOrStdout(), "%s %s boot %s\n", s.ID, s.Stage, s.BootID); err != nil {
					return err
				}
			}
			return nil
		}
		s, err := client.InspectBaseVerificationBoot(cmd.Context(), args[0])
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, s)
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "Initial inspection %s: %s. Campaign and publication gates remain.\n", s.ID, s.Stage)
		return err
	}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime administration socket")
	return command
}
