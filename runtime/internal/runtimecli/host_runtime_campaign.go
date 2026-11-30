package runtimecli

import (
	"fmt"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/spf13/cobra"
)

func newRuntimeBaseCampaign(options *globalOptions, inspect bool) *cobra.Command {
	var socket string
	var request machined.BaseCampaignRequest
	use, short, args := "certify-base-campaign PLAN-ID", "Retain the plan's gate proofs: write, cold persistence and release for both clones, or the local gate's one write and release", cobra.ExactArgs(1)
	if inspect {
		use, short, args = "base-campaigns", "Read retained complete campaign certificates without guest effects", cobra.NoArgs
	}
	command := &cobra.Command{Use: use, Short: short, Args: args, Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, args []string) error {
		client := machined.NewClient(socket)
		defer client.Close()
		if inspect {
			items, err := client.BaseCampaignCertificates(cmd.Context())
			if err != nil {
				return err
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, items)
			}
			for _, item := range items {
				if _, err := fmt.Fprintf(cmd.OutOrStdout(), "%s plan %s candidate %s gate %s\n", item.ID, item.PlanID, item.CandidateID, item.Gate.Effective()); err != nil {
					return err
				}
			}
			return nil
		}
		request.PlanID = args[0]
		item, err := client.CertifyBaseCampaign(cmd.Context(), request)
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, item)
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "Certificate %s (%s) retained for candidate %s. Base publication remains separate.\n", item.ID, item.Gate.Effective(), item.CandidateID)
		return err
	}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime administration socket")
	if !inspect {
		command.Flags().StringVar(&request.RequestID, "request-id", "", "Stable 32-character request identity")
		command.Flags().StringVar(&request.StorageLayoutID, "storage-layout-id", "", "Expected complete source layout")
		_ = command.MarkFlagRequired("request-id")
		_ = command.MarkFlagRequired("storage-layout-id")
	}
	return command
}
