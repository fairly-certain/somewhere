package runtimecli

import (
	"fmt"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/runtime/internal/instanceenv"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/spf13/cobra"
)

func newRuntimeConfigureInstance(options *globalOptions) *cobra.Command {
	var socket string
	command := &cobra.Command{Use: "configure-instance ID", Short: "Create or check a running clone's public Forge identity and address", Args: cobra.ExactArgs(1), Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, args []string) error {
		client := machined.NewClient(socket)
		defer client.Close()
		receipt, err := instanceenv.Configure(cmd.Context(), client, args[0])
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, receipt)
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "Public instance settings ready for %s. Restart existing application processes to load these settings.\n", receipt.Binding.URLHost)
		return err
	}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime administration socket")
	return command
}
