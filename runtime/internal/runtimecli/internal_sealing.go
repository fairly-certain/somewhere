package runtimecli

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/runtime/internal/baseinputs"
	"github.com/fairly-certain/somewhere/runtime/internal/baseseal"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/spf13/cobra"
)

func newInternalVerifySealingData(prepare bool) *cobra.Command {
	var leaseFD int
	use, operation := "verify-sealing-data RESERVATION-ID", baseinputs.VerifySealingData
	if prepare {
		use, operation = "prepare-sealing-data RESERVATION-ID", baseinputs.PrepareSealingData
	}
	command := &cobra.Command{Use: use, Hidden: true, Args: cobra.ExactArgs(1), Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, args []string) error {
		receipt, err := operation(cmd.Context(), args[0], leaseFD)
		if err != nil {
			return err
		}
		return output.Encode(cmd.OutOrStdout(), output.JSON, receipt)
	}}
	command.Flags().IntVar(&leaseFD, "lease-fd", -1, "Inherited workspace lease descriptor")
	_ = command.MarkFlagRequired("lease-fd")
	return command
}

func newInternalInspectSealingInputs() *cobra.Command {
	var storageSHA string
	command := &cobra.Command{Use: "inspect-sealing-inputs", Hidden: true, Args: cobra.NoArgs, Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, _ []string) error {
		raw, err := io.ReadAll(io.LimitReader(cmd.InOrStdin(), 2*baseseal.MaxPayloadBytes+1))
		if err != nil || len(raw) > 2*baseseal.MaxPayloadBytes {
			return errors.New("sealing request exceeds its byte limit")
		}
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()
		var inputs baseseal.Inputs
		if err := decoder.Decode(&inputs); err != nil {
			return errors.New("invalid public sealing request") //nolint:gocritic // debt(cause): drops the sealing request decode error
		}
		if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
			return errors.New("invalid public sealing request")
		}
		review, err := baseinputs.InspectSealingInputs(inputs)
		if err != nil {
			return err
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
		selected, err := machined.ReviewApplicationStorageRecipe(review, hex.EncodeToString(digest.Sum(nil)), storageSHA)
		if err != nil {
			return err
		}
		return output.Encode(cmd.OutOrStdout(), output.JSON, selected)
	}}
	command.Flags().StringVar(&storageSHA, "storage-sha256", "", "Complete preparation storage contract digest")
	return command
}

func newInternalPrepareApplicationBuilder() *cobra.Command {
	return &cobra.Command{Use: "prepare-application-builder RESERVATION-ID", Hidden: true, Args: cobra.ExactArgs(1), Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, args []string) error {
		err := machined.RunApplicationPreparation(cmd.Context(), args[0], cmd.OutOrStdout(), cmd.ErrOrStderr())
		var exited *exec.ExitError
		if errors.As(err, &exited) {
			return clierror.New("", "application preparation failed").WithExitCode(exited.ExitCode()).WithQuiet()
		}
		return err
	}}
}
