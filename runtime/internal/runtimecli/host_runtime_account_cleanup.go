package runtimecli

import (
	"fmt"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/spf13/cobra"
)

func newRuntimeAccountCleanups(options *globalOptions) *cobra.Command {
	var socket string
	command := &cobra.Command{Use: "account-cleanups", Short: "Read account cleanup progress without changing machines", Args: cobra.NoArgs, Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, _ []string) error {
		client := machined.NewClient(socket)
		defer client.Close()
		items, err := client.AccountCleanups(cmd.Context())
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, items)
		}
		for _, item := range items {
			if _, err := fmt.Fprintf(cmd.OutOrStdout(), "%s %s %s\n", item.ID, item.MachineID, item.Stage); err != nil {
				return err
			}
		}
		return nil
	}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime administration socket")
	return command
}

func newRuntimeCleanupAccount(options *globalOptions) *cobra.Command {
	var socket, request string
	command := &cobra.Command{Use: "cleanup-machine-account STORAGE-CLEANUP-ID", Short: "Remove only the reviewed inactive locked host account and empty group", Args: cobra.ExactArgs(1), Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, args []string) error {
		client := machined.NewClient(socket)
		defer client.Close()
		item, err := client.CleanupMachineAccount(cmd.Context(), args[0], request)
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, item)
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "Account cleanup %s: %s. Numeric reservations and machine names remain held for final retirement.\n", item.ID, item.Stage)
		return err
	}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime administration socket")
	command.Flags().StringVar(&request, "request-id", "", "Stable 32-character hexadecimal ID for this account cleanup")
	if err := command.MarkFlagRequired("request-id"); err != nil {
		panic(err)
	}
	return command
}
