package runtimecli

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/runtime/internal/baseinputs"
	"github.com/fairly-certain/somewhere/runtime/internal/basework"
	"github.com/spf13/cobra"
)

func newInternalPublicData(operation string) *cobra.Command {
	var boot string
	leaseFD := -1
	use, args := operation, cobra.NoArgs
	if operation == "execute-public-base-data" {
		use, args = operation+" BUILD-ID", cobra.ExactArgs(1)
	}
	command := &cobra.Command{Use: use, Hidden: true, Args: args, Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, args []string) error {
		switch operation {
		case "execute-public-base-data":
			return baseinputs.RunPublicDataGuest(cmd.Context(), args[0], boot, cmd.InOrStdin(), cmd.OutOrStdout(), cmd.ErrOrStderr())
		case "provision-public-base-data":
			return baseinputs.ProvisionPublicData(cmd.Context(), boot, leaseFD, cmd.InOrStdin(), cmd.OutOrStdout())
		case "inspect-public-data-inputs":
			raw, err := io.ReadAll(io.LimitReader(cmd.InOrStdin(), 2*basework.MaxMetadataBytes+1))
			if err != nil || len(raw) > 2*basework.MaxMetadataBytes {
				return basework.ErrWork
			}
			var approval basework.DataApproval
			decoder := json.NewDecoder(bytes.NewReader(raw))
			decoder.DisallowUnknownFields()
			if decoder.Decode(&approval) != nil || !errors.Is(decoder.Decode(new(any)), io.EOF) {
				return basework.ErrWork
			}
			sha, err := companionDigest("/proc/self/exe")
			if err != nil {
				return err
			}
			review, err := baseinputs.InspectPublicDataInputs(approval, sha)
			if err != nil {
				return err
			}
			return output.Encode(cmd.OutOrStdout(), output.JSON, review)
		}
		return basework.ErrWork
	}}
	if operation != "inspect-public-data-inputs" {
		command.Flags().StringVar(&boot, "expected-boot-id", "", "Expected current guest boot")
		_ = command.MarkFlagRequired("expected-boot-id")
	}
	if operation == "provision-public-base-data" {
		command.Flags().IntVar(&leaseFD, "work-lease-fd", -1, "Inherited root work lease")
		_ = command.MarkFlagRequired("work-lease-fd")
	}
	return command
}
