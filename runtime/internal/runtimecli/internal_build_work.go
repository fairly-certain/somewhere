package runtimecli

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/runtime/internal/baseinputs"
	"github.com/fairly-certain/somewhere/runtime/internal/basework"
	"github.com/spf13/cobra"
)

func newInternalInspectBuildWork(execute bool) *cobra.Command {
	use := "inspect-public-build-inputs"
	args := cobra.NoArgs
	leaseFD := -1
	if execute {
		use, args = "provision-public-base-build INPUTS PLAN", cobra.ExactArgs(2)
	}
	command := &cobra.Command{Use: use, Hidden: true, Args: args, Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, paths []string) error {
		raw, err := io.ReadAll(io.LimitReader(cmd.InOrStdin(), 2*basework.MaxMetadataBytes+1))
		if err != nil || len(raw) > 2*basework.MaxMetadataBytes {
			return basework.ErrWork
		}
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()
		var inputs basework.Inputs
		if decoder.Decode(&inputs) != nil || !errors.Is(decoder.Decode(new(any)), io.EOF) {
			return basework.ErrWork
		}
		if execute {
			result, err := baseinputs.ProvisionPublicBuild(cmd.Context(), inputs, paths[0], paths[1], cmd.ErrOrStderr(), leaseFD)
			if err != nil {
				return err
			}
			return output.Encode(cmd.OutOrStdout(), output.JSON, result)
		}
		self, err := os.Open("/proc/self/exe")
		if err != nil {
			return err
		}
		defer func() { _ = self.Close() }()
		digest := sha256.New()
		if _, err := io.Copy(digest, self); err != nil {
			return err
		}
		review, err := baseinputs.InspectBuildWork(inputs, hex.EncodeToString(digest.Sum(nil)))
		if err != nil {
			return err
		}
		return output.Encode(cmd.OutOrStdout(), output.JSON, review)
	}}
	if execute {
		command.Flags().IntVar(&leaseFD, "work-lease-fd", -1, "Inherited root work lease")
		_ = command.MarkFlagRequired("work-lease-fd")
	}
	return command
}

func newInternalRunPublicBuildGuest() *cobra.Command {
	var boot string
	command := &cobra.Command{Use: "execute-public-base-build BUILD-ID", Hidden: true, Args: cobra.ExactArgs(1), Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, args []string) error {
		return baseinputs.RunPublicBuildGuest(cmd.Context(), args[0], boot, cmd.OutOrStdout(), cmd.ErrOrStderr())
	}}
	command.Flags().StringVar(&boot, "expected-boot-id", "", "Expected current guest boot")
	_ = command.MarkFlagRequired("expected-boot-id")
	return command
}
