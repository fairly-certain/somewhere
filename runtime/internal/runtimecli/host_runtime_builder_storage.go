package runtimecli

import (
	"fmt"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/spf13/cobra"
)

func runtimeBuilderDisks(values []string) ([]machined.BuilderStorageDisk, error) {
	var disks []machined.BuilderStorageDisk
	for _, value := range values {
		key, raw, found := strings.Cut(value, "=")
		gib, err := strconv.ParseUint(raw, 10, 32)
		if !found || err != nil || gib == 0 || gib > 65536 {
			return nil, fmt.Errorf("data disk %q requires KEY=GIB, such as database=20 or containers=20", value)
		}
		disks = append(disks, machined.BuilderStorageDisk{Key: key, CapacityBytes: int64(gib) << 30})
	}
	return disks, nil
}

func newRuntimeBuilderStorage(options *globalOptions) *cobra.Command {
	var socket string
	command := &cobra.Command{
		Use: "builder-storage", Short: "Read fresh builder storage operations without contacting guests", Args: cobra.NoArgs,
		Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			client := machined.NewClient(socket)
			defer client.Close()
			items, err := client.BuilderStorages(cmd.Context())
			if err != nil {
				return err
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, items)
			}
			writer := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
			_, _ = fmt.Fprintln(writer, "BUILDER\tOPERATION\tSTAGE\tDISKS\tBOOTS")
			for _, item := range items {
				_, _ = fmt.Fprintf(writer, "%s\t%s\t%s\t%d\t%d\n", item.Machine.Spec.Name, item.ID, item.Stage, len(item.VolumeIDs), len(item.Boots))
			}
			return writer.Flush()
		},
	}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime Unix socket")
	return command
}
