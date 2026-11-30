package runtimecli

import (
	"fmt"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/spf13/cobra"
)

func newRuntimeDestroy(options *globalOptions) *cobra.Command {
	var socket, request string
	var force bool
	command := &cobra.Command{Use: "destroy ID", Short: "Resume checked machine destruction through terminal retirement", Args: cobra.ExactArgs(1), Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, args []string) error {
		client := machined.NewClient(socket)
		defer client.Close()
		item, err := client.DestroyMachine(cmd.Context(), args[0], request, force)
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, item)
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "Destroyed %s (%s). Owned resources released; recovery history retained.\n", item.Retirement.Machine.Spec.Name, item.Retirement.Machine.ID)
		return err
	}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime administration socket")
	command.Flags().StringVar(&request, "request-id", "", "Stable 32-character hexadecimal ID for the complete destruction")
	command.Flags().BoolVar(&force, "force", false, "Force checked VMM stops; preserve this policy on every retry")
	if err := command.MarkFlagRequired("request-id"); err != nil {
		panic(err)
	}
	return command
}
