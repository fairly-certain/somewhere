package runtimecli

import (
	"fmt"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/spf13/cobra"
)

func newRuntimeBuilderSeals(options *globalOptions) *cobra.Command {
	var socket string
	command := &cobra.Command{Use: "builder-seals", Short: "Read builder sealing reservations without starting guests", Args: cobra.NoArgs, Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, _ []string) error {
		client := machined.NewClient(socket)
		defer client.Close()
		items, err := client.BuilderSealReservations(cmd.Context())
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, items)
		}
		for _, item := range items {
			if _, err := fmt.Fprintf(cmd.OutOrStdout(), "%s %s %s boot %s\n", item.ID, item.Machine.Spec.Name, item.Stage, item.AttemptID); err != nil {
				return err
			}
		}
		return nil
	}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime administration socket")
	return command
}

func newRuntimeBuilderSealAction(options *globalOptions, abandon bool) *cobra.Command {
	var socket, request, layout string
	use, short := "reserve-builder-seal MACHINE-ID", "Exclude guest commands and new boots for this builder's current boot; no guest cleanup or publication"
	if abandon {
		use, short = "abandon-builder-seal RESERVATION-ID", "Release an incomplete sealing reservation after checked inactivity and unchanged root lineage"
	}
	command := &cobra.Command{Use: use, Short: short, Args: cobra.ExactArgs(1), Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, args []string) error {
		client := machined.NewClient(socket)
		defer client.Close()
		var item machined.BuilderSealReservation
		var err error
		if abandon {
			item, err = client.AbandonBuilderSeal(cmd.Context(), args[0])
		} else if layout != "" {
			item, err = client.ReserveCompleteBuilderSeal(cmd.Context(), args[0], request, layout)
		} else {
			item, err = client.ReserveBuilderSeal(cmd.Context(), args[0], request)
		}
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, item)
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "Builder sealing reservation %s: %s. Application sealing and publication remain pending.\n", item.ID, item.Stage)
		return err
	}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime administration socket")
	if !abandon {
		command.Flags().StringVar(&layout, "storage-layout-id", "", "Expected complete layout from a prepared builder")
		command.Flags().StringVar(&request, "request-id", "", "Stable 32-character hexadecimal ID for this boot's sealing intent")
		if err := command.MarkFlagRequired("request-id"); err != nil {
			panic(err)
		}
	}
	return command
}
