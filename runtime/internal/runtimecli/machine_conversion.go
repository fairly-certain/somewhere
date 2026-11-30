package runtimecli

import (
	"fmt"
	"text/tabwriter"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/spf13/cobra"
)

func newMachineConversion(options *globalOptions) *cobra.Command {
	command := &cobra.Command{Use: "conversion", Short: "Inspect source evidence for runtime conversion", Args: cobra.NoArgs}
	var socket string
	command.PersistentFlags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime Unix socket")
	command.AddCommand(newConversionBackupCopy(options))
	command.AddCommand(&cobra.Command{
		Use: "ledger", Short: "Read durable conversion records without entering guests", Args: cobra.NoArgs,
		Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			client := machined.NewClient(socket)
			defer client.Close()
			items, err := client.Migrations(cmd.Context())
			if err != nil {
				return err
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, items)
			}
			writer := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
			_, _ = fmt.Fprintln(writer, "SOURCE HOST\tPROJECT\tMACHINE\tSTAGE\tMIGRATION ID")
			for _, item := range items {
				_, _ = fmt.Fprintf(writer, "%s\t%s\t%s\t%s\t%s\n", item.SourceHost, item.Project, item.Source.Name, item.Stage, item.ID)
			}
			return writer.Flush()
		},
	})
	return command
}
