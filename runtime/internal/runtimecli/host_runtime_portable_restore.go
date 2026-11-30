package runtimecli

import (
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/spf13/cobra"
)

func newRuntimePortableRestore(options *globalOptions, operation string) *cobra.Command {
	var socket, name, request string
	var force bool
	cmd := &cobra.Command{Use: operation, Annotations: map[string]string{skipConfigAnnotation: "true"}, Args: cobra.ExactArgs(1)}
	switch operation {
	case "portable-restores", "application-restores", "portable-restore-cancellations":
		cmd.Short = "Read this user's portable VM restoration records"
		cmd.Args = cobra.NoArgs
	case "admit-application-restore":
		cmd.Use += " RESTORE"
		cmd.Short = "Admit this completed restored VM to normal Forge application workflows"
	case "review-portable-restore":
		cmd.Use += " IMPORT"
		cmd.Short = "Review retained archive shape and conservative restoration capacity"
	case "restore-portable-backup":
		cmd.Use += " IMPORT"
		cmd.Short = "Restore a new independent VM through isolated identity preparation and cold boot"
		cmd.Flags().StringVar(&name, "name", "", "New destination machine name")
		cmd.Flags().StringVar(&request, "request-id", "", "Stable 32-character hexadecimal restoration request identity")
		for _, flag := range []string{"name", "request-id"} {
			if err := cmd.MarkFlagRequired(flag); err != nil {
				panic(err)
			}
		}
	case "cancel-portable-restore":
		cmd.Use += " RESTORE"
		cmd.Short = "Cancel an unfinished restore, destroy its destination and retain its imported backup"
		cmd.Flags().StringVar(&request, "request-id", "", "Stable cancellation request identity")
		if err := cmd.MarkFlagRequired("request-id"); err != nil {
			panic(err)
		}
		cmd.Flags().BoolVar(&force, "force", false, "Force retirement of the isolated destination")
	case "stop-portable-restore":
		cmd.Use += " RESTORE"
		cmd.Short = "Stop only the isolated guest owned by this portable restoration"
		cmd.Flags().BoolVar(&force, "force", false, "Force stop while retaining the incomplete restoration and its archive")
	}
	cmd.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime Unix socket")
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		client := machined.NewClient(socket)
		defer client.Close()
		var value any
		var err error
		switch operation {
		case "application-restores":
			value, err = client.ApplicationRestores(cmd.Context())
		case "admit-application-restore":
			value, err = client.AdmitApplicationRestore(cmd.Context(), args[0])
		case "portable-restores":
			value, err = client.PortableRestores(cmd.Context())
		case "portable-restore-cancellations":
			value, err = client.PortableRestoreCancellations(cmd.Context())
		case "cancel-portable-restore":
			value, err = client.CancelPortableRestore(cmd.Context(), args[0], request, force)
		case "review-portable-restore":
			value, err = client.ReviewPortableRestore(cmd.Context(), args[0])
		case "restore-portable-backup":
			value, err = client.RestorePortableBackup(cmd.Context(), machined.PortableRestoreRequest{ImportID: args[0], RequestID: request, Name: name})
		case "stop-portable-restore":
			value, err = client.StopPortableRestore(cmd.Context(), args[0], force)
		}
		if err != nil {
			return err
		}
		if options.format == output.Quiet {
			return nil
		}
		format := options.format
		if !structured(format) {
			format = output.JSON
		}
		return output.Encode(cmd.OutOrStdout(), format, value)
	}
	return cmd
}
