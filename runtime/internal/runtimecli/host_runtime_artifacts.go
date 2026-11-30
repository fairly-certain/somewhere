package runtimecli

import (
	"fmt"
	"text/tabwriter"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/fairly-certain/somewhere/runtime/internal/runtimeimage"
	"github.com/spf13/cobra"
)

func newRuntimeImport(options *globalOptions, kind runtimeimage.Kind) *cobra.Command {
	var approved, socket string
	command := &cobra.Command{
		Use: "import-" + string(kind) + " DIRECTORY", Short: "Copy an approved artifact into private runtime storage", Args: cobra.ExactArgs(1),
		Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, args []string) error {
			client := machined.NewClient(socket)
			defer client.Close()
			receipt, err := client.ImportArtifact(cmd.Context(), kind, args[0], approved)
			if err != nil {
				return err
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, receipt)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Stored %s artifact %s (%s).\nOffline verification passed. Live boot qualification is still required.\n", kind, receipt.Artifact.Description.ManifestSHA256, receipt.Artifact.Description.Architecture)
			return err
		},
	}
	command.Flags().StringVar(&approved, "sha256", "", "Manifest SHA-256 approved from a trusted build or release")
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime Unix socket")
	if err := command.MarkFlagRequired("sha256"); err != nil {
		panic(err)
	}
	return command
}

func newRuntimeArtifacts(options *globalOptions) *cobra.Command {
	var socket string
	command := &cobra.Command{
		Use: "artifacts", Short: "Read stored artifact receipts without booting guests", Args: cobra.NoArgs,
		Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			client := machined.NewClient(socket)
			defer client.Close()
			items, err := client.Artifacts(cmd.Context())
			if err != nil {
				return err
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, items)
			}
			writer := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
			_, _ = fmt.Fprintln(writer, "KIND\tARCHITECTURE\tVERSION\tMANIFEST SHA-256\tVERIFICATION")
			for _, item := range items {
				version := item.Description.RuntimeVersion
				if version == "" {
					version = item.Description.KernelRelease
				}
				_, _ = fmt.Fprintf(writer, "%s\t%s\t%s\t%s\t%s\n", item.Description.Kind, item.Description.Architecture, version, item.Description.ManifestSHA256, item.Validation)
			}
			return writer.Flush()
		},
	}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime Unix socket")
	return command
}

func newRuntimeArtifactImports(options *globalOptions) *cobra.Command {
	var socket string
	command := &cobra.Command{
		Use: "imports", Short: "Read artifact import progress and recovery history", Args: cobra.NoArgs,
		Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			client := machined.NewClient(socket)
			defer client.Close()
			items, err := client.ArtifactImports(cmd.Context())
			if err != nil {
				return err
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, items)
			}
			writer := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
			_, _ = fmt.Fprintln(writer, "IMPORT ID\tKIND\tSTAGE\tERROR")
			for _, item := range items {
				_, _ = fmt.Fprintf(writer, "%s\t%s\t%s\t%s\n", item.ID, item.Description.Kind, item.Stage, item.ErrorCode)
			}
			return writer.Flush()
		},
	}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime Unix socket")
	return command
}
