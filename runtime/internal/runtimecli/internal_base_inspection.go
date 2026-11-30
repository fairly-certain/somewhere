package runtimecli

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/runtime/internal/baseinputs"
	"github.com/fairly-certain/somewhere/runtime/internal/baseseal"
	"github.com/spf13/cobra"
	"io"
	"os"
)

func newInternalCloneInputReview(operation string) *cobra.Command {
	return &cobra.Command{Use: operation, Hidden: true, Args: cobra.NoArgs, Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, _ []string) error {
		raw, err := io.ReadAll(io.LimitReader(cmd.InOrStdin(), 2*baseseal.MaxPayloadBytes+1))
		if err != nil || len(raw) > 2*baseseal.MaxPayloadBytes {
			return errors.New("clone inputs exceed their byte limit")
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		var inputs baseseal.Inputs
		if dec.Decode(&inputs) != nil {
			return errors.New("invalid clone inputs")
		}
		if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
			return errors.New("invalid clone inputs")
		}
		self, err := os.Open("/proc/self/exe")
		if err != nil {
			return err
		}
		defer func() { _ = self.Close() }()
		hash := sha256.New()
		if _, err := io.Copy(hash, self); err != nil {
			return err
		}
		review, err := baseinputs.ReviewCloneInputs(inputs, hex.EncodeToString(hash.Sum(nil)))
		if err != nil {
			return err
		}
		return output.Encode(cmd.OutOrStdout(), output.JSON, review)
	}}
}
func newInternalCloneInspection(tools bool) *cobra.Command {
	var leaseFD int
	use := "inspect-application-clone STEP-ID"
	if tools {
		use = "inspect-clone-tools STEP-ID"
	}
	command := &cobra.Command{Use: use, Hidden: true, Args: cobra.ExactArgs(1), Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, args []string) error {
		if tools {
			digest, err := baseinputs.InspectCloneTools(cmd.Context(), args[0], leaseFD)
			if err != nil {
				return err
			}
			return output.Encode(cmd.OutOrStdout(), output.JSON, digest)
		}
		receipt, err := baseinputs.RunCloneInspection(cmd.Context(), args[0])
		if err != nil {
			return err
		}
		return output.Encode(cmd.OutOrStdout(), output.JSON, receipt)
	}}
	if tools {
		command.Flags().IntVar(&leaseFD, "lease-fd", -1, "Inherited workspace lease")
		_ = command.MarkFlagRequired("lease-fd")
	}
	return command
}

func newInternalCloneRepositoryProbe(child bool) *cobra.Command {
	var leaseFD int
	use := "probe-application-clone-repositories STEP-ID"
	if child {
		use = "probe-clone-repositories STEP-ID"
	}
	command := &cobra.Command{Use: use, Hidden: true, Args: cobra.ExactArgs(1), Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, args []string) error {
		if child {
			proof, err := baseinputs.ProbeCloneRepositories(cmd.Context(), args[0], leaseFD)
			if err != nil {
				return err
			}
			return output.Encode(cmd.OutOrStdout(), output.JSON, proof)
		}
		receipt, err := baseinputs.RunCloneRepositoryProbe(cmd.Context(), args[0])
		if err != nil {
			return err
		}
		return output.Encode(cmd.OutOrStdout(), output.JSON, receipt)
	}}
	if child {
		command.Flags().IntVar(&leaseFD, "lease-fd", -1, "Inherited workspace lease")
		_ = command.MarkFlagRequired("lease-fd")
	}
	return command
}

func newInternalCloneProbe() *cobra.Command {
	return &cobra.Command{Use: "probe-application-clone STEP-ID", Hidden: true, Args: cobra.ExactArgs(1), Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, args []string) error {
		receipt, err := baseinputs.RunCloneProbe(cmd.Context(), args[0])
		if err != nil {
			return err
		}
		return output.Encode(cmd.OutOrStdout(), output.JSON, receipt)
	}}
}
