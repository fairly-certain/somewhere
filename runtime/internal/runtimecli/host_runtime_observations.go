package runtimecli

import (
	"fmt"
	"text/tabwriter"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/spf13/cobra"
)

func newRuntimeObservations(options *globalOptions) *cobra.Command {
	var socket string
	command := &cobra.Command{Use: "observations", Short: "Read bounded lifecycle and cgroup observations without waking guests", Args: cobra.NoArgs,
		Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			client := machined.NewClient(socket)
			defer client.Close()
			result, err := client.ObserveMachines(cmd.Context())
			if err != nil {
				return err
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, result)
			}
			writer := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
			_, _ = fmt.Fprintln(writer, "NAME\tSTATE\tDESIRED\tSOURCE\tCONTROL\tGUEST RAM MiB\tCGROUP MiB\tRESERVED MiB\tREASON")
			for _, item := range result.Machines {
				current := "unknown"
				if item.MemoryCurrentBytes != nil {
					current = fmt.Sprintf("%.1f", float64(*item.MemoryCurrentBytes)/(1<<20))
				}
				_, _ = fmt.Fprintf(writer, "%s\t%s\t%s\t%s\t%t\t%d\t%s\t%d\t%s\n", item.Machine.Spec.Name, item.State, item.Desired, item.Source, item.ControlReady, item.Machine.Spec.MemoryMiB, current, item.JournalReservationBytes>>20, item.Reason)
			}
			return writer.Flush()
		}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime administration socket")
	return command
}
