package runtimecli

import (
	"fmt"
	"path/filepath"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/runtime/internal/baseinputs"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/spf13/cobra"
)

func newRuntimeApplicationPreparation(options *globalOptions) *cobra.Command {
	var socket, directory, approved string
	command := &cobra.Command{
		Use: "prepare-application-builder-seal RESERVATION-ID", Short: "Prepare a held application builder using approved data and a retained cleanup recipe",
		Args: cobra.ExactArgs(1), Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, args []string) error {
			source, err := filepath.Abs(directory)
			if err != nil {
				return err
			}
			prepared, err := baseinputs.LoadSealingInputs(cmd.Context(), source, approved)
			if err != nil {
				return err
			}
			inputs, err := prepared.RuntimeInputs()
			if err != nil {
				return err
			}
			client := machined.NewClient(socket)
			defer client.Close()
			item, err := client.PrepareApplicationBuilderSeal(cmd.Context(), args[0], inputs)
			if err != nil {
				return err
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, item)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Application preparation for %s: %s. Clean shutdown and immutable capture remain separate operations. No application base is published.\n", item.ReservationID, item.Stage)
			return err
		},
	}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime administration socket")
	command.Flags().StringVar(&directory, "inputs", "", "Directory containing the approved sealing inputs")
	command.Flags().StringVar(&approved, "sha256", "", "Approved SHA-256 of the sealing input plan")
	_ = command.MarkFlagRequired("inputs")
	_ = command.MarkFlagRequired("sha256")
	return command
}

func newRuntimeBuilderPreparation(options *globalOptions, inspect bool) *cobra.Command {
	var socket string
	use, short, args := "prepare-builder-seal RESERVATION-ID", "Run the pinned guest cleanup recipe for one held builder boot", cobra.ExactArgs(1)
	if inspect {
		use, short, args = "builder-preparations", "Read retained guest preparation evidence without starting or changing a VM", cobra.NoArgs
	}
	command := &cobra.Command{Use: use, Short: short, Args: args, Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, args []string) error {
		client := machined.NewClient(socket)
		defer client.Close()
		if inspect {
			items, err := client.BuilderSealPreparations(cmd.Context())
			if err != nil {
				return err
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, items)
			}
			for _, item := range items {
				if _, err := fmt.Fprintf(cmd.OutOrStdout(), "%s %s recipe %s\n", item.ReservationID, item.Stage, item.Binding.RecipeSHA256); err != nil {
					return err
				}
			}
			return nil
		}
		item, err := client.PrepareBuilderSeal(cmd.Context(), args[0])
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, item)
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "Guest preparation for %s: %s. Clean shutdown and immutable capture remain pending.\n", item.ReservationID, item.Stage)
		return err
	}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime administration socket")
	return command
}
