package runtimecli

import (
	"fmt"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/spf13/cobra"
)

func newRuntimeGenerationRetirementReview(options *globalOptions) *cobra.Command {
	var socket string
	command := &cobra.Command{Use: "review-generation-retirement GENERATION-ID", Short: "Review exact unused disk snapshots without publishing retirement or deleting storage", Args: cobra.ExactArgs(1), Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, args []string) error {
		client := machined.NewClient(socket)
		defer client.Close()
		item, err := client.ReviewGenerationRetirement(cmd.Context(), args[0])
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, item)
		}
		if _, err := fmt.Fprintf(cmd.OutOrStdout(), "Generation %s: %d snapshots, review SHA-256 %s. No intent or deletion performed.\n", item.Plan.Generation.ID, len(item.Plan.Objects), item.SHA256); err != nil {
			return err
		}
		for _, object := range item.Plan.Objects {
			if _, err := fmt.Fprintf(cmd.OutOrStdout(), "  %s GUID %s (%d logical bytes)\n", object.Name, object.GUID, object.Bytes); err != nil {
				return err
			}
		}
		return nil
	}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime Unix socket")
	return command
}

func newRuntimeGenerationRetirement(options *globalOptions, cancel bool) *cobra.Command {
	var socket string
	var q machined.GenerationRetirementRequest
	use, short := "retire-disk-generation GENERATION-ID", "Retire exact reviewed snapshots, retaining capture history and revoking future readers"
	if cancel {
		use, short = "cancel-generation-retirement RETIREMENT-ID", "Cancel a retirement only before removal authority is published"
	}
	command := &cobra.Command{Use: use, Short: short, Args: cobra.ExactArgs(1), Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, args []string) error {
		client := machined.NewClient(socket)
		defer client.Close()
		var item machined.GenerationRetirement
		var err error
		if cancel {
			item, err = client.CancelGenerationRetirement(cmd.Context(), args[0], q.RequestID)
		} else {
			item, err = client.RetireDiskGeneration(cmd.Context(), args[0], q)
		}
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, item)
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "Generation retirement %s: %s. Capture history retained.\n", item.ID, item.Stage)
		return err
	}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime Unix socket")
	command.Flags().StringVar(&q.RequestID, "request-id", "", "Stable 32-character request for unchanged retries")
	_ = command.MarkFlagRequired("request-id")
	if !cancel {
		command.Flags().StringVar(&q.ReviewSHA256, "review-sha256", "", "Exact SHA-256 returned by review-generation-retirement")
		_ = command.MarkFlagRequired("review-sha256")
	}
	return command
}

func newRuntimeGenerationRetirements(options *globalOptions) *cobra.Command {
	var socket string
	command := &cobra.Command{Use: "generation-retirements", Short: "Read retirement and cancellation history without native storage effects", Args: cobra.NoArgs, Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, _ []string) error {
		client := machined.NewClient(socket)
		defer client.Close()
		items, err := client.GenerationRetirements(cmd.Context())
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, items)
		}
		for _, item := range items {
			if _, err := fmt.Fprintf(cmd.OutOrStdout(), "%s generation %s: %s %s\n", item.ID, item.Plan.Generation.ID, item.Stage, item.ErrorCode); err != nil {
				return err
			}
		}
		return nil
	}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime Unix socket")
	return command
}
