package runtimecli

import (
	"fmt"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/spf13/cobra"
)

func newRuntimeBaseVerification(options *globalOptions, inspect bool) *cobra.Command {
	var socket string
	var request machined.BaseVerificationRequest
	var gate string
	use, short, args := "prepare-base-verification GENERATION-ID", "Retain an application candidate and its verification clones (two, or one for the local gate) without claiming verification success", cobra.ExactArgs(1)
	if inspect {
		use, short, args = "base-verifications", "Read retained base verification plans without guest effects", cobra.NoArgs
	}
	command := &cobra.Command{Use: use, Short: short, Args: args, Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, args []string) error {
		client := machined.NewClient(socket)
		defer client.Close()
		if inspect {
			items, err := client.BaseVerificationPlans(cmd.Context())
			if err != nil {
				return err
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, items)
			}
			for _, p := range items {
				if _, err := fmt.Fprintf(cmd.OutOrStdout(), "%s %s candidate %s gate %s\n", p.ID, p.Stage, p.Source.ID, p.Gate.Effective()); err != nil {
					return err
				}
			}
			return nil
		}
		request.GenerationID = args[0]
		request.Gate = machined.BaseVerificationGate(gate)
		p, err := client.PrepareBaseVerification(cmd.Context(), request)
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, p)
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "Verification plan %s retained. No guest checks or base publication performed.\n", p.ID)
		return err
	}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime administration socket")
	if !inspect {
		command.Flags().StringVar(&request.StorageLayoutID, "storage-layout-id", "", "Explicit complete source layout; omit for a legacy root candidate")
		command.Flags().StringVar(&request.RequestID, "request-id", "", "Stable 32-character request identity")
		command.Flags().StringVar(&request.FirstMachineID, "first-machine", "", "First verification clone")
		command.Flags().StringVar(&request.SecondMachineID, "second-machine", "", "Second independent verification clone; omit for the local gate")
		command.Flags().StringVar(&gate, "gate", string(machined.CompleteCampaignGate), "Verification gate: "+string(machined.CompleteCampaignGate)+" (two clones, write and cold boots) or "+string(machined.LocalGate)+" (one clone, one boot)")
		for _, f := range []string{"request-id", "first-machine"} {
			_ = command.MarkFlagRequired(f)
		}
	}
	return command
}
func newRuntimeVerificationBoot(options *globalOptions, inspect bool) *cobra.Command {
	var socket string
	var request machined.BaseVerificationBootRequest
	use, short, args := "reserve-base-verification-boot PLAN-ID MACHINE-ID", "Exclude ordinary writers on one verified clone boot; no guest checks", cobra.ExactArgs(2)
	if inspect {
		use, short, args = "base-verification-boots", "Read retained verification boot reservations without guest effects", cobra.NoArgs
	}
	command := &cobra.Command{Use: use, Short: short, Args: args, Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, args []string) error {
		client := machined.NewClient(socket)
		defer client.Close()
		if inspect {
			items, err := client.BaseVerificationBoots(cmd.Context())
			if err != nil {
				return err
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, items)
			}
			for _, b := range items {
				if _, err := fmt.Fprintf(cmd.OutOrStdout(), "%s %s machine %s\n", b.ID, b.Stage, b.Clone.Machine.ID); err != nil {
					return err
				}
			}
			return nil
		}
		request.PlanID, request.MachineID = args[0], args[1]
		b, err := client.ReserveBaseVerificationBoot(cmd.Context(), request)
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, b)
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "Verification boot %s: %s. Guest commands and new boots are excluded until checked release.\n", b.ID, b.Stage)
		return err
	}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime administration socket")
	if !inspect {
		command.Flags().StringVar(&request.StorageLayoutID, "storage-layout-id", "", "Explicit complete source layout; omit for a legacy root candidate")
		command.Flags().StringVar(&request.RequestID, "request-id", "", "Stable 32-character request identity")
		_ = command.MarkFlagRequired("request-id")
	}
	return command
}
func newRuntimeVerificationAbandon(options *globalOptions, boot bool) *cobra.Command {
	var socket string
	use, short := "abandon-base-verification PLAN-ID", "Abandon a verification plan after all held boots are released"
	if boot {
		use, short = "abandon-base-verification-boot RESERVATION-ID", "Release a verification boot only after positive inactivity and unchanged lineage"
	}
	command := &cobra.Command{Use: use, Short: short, Args: cobra.ExactArgs(1), Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, args []string) error {
		client := machined.NewClient(socket)
		defer client.Close()
		var item any
		var err error
		if boot {
			item, err = client.AbandonBaseVerificationBoot(cmd.Context(), args[0])
		} else {
			item, err = client.AbandonBaseVerification(cmd.Context(), args[0])
		}
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, item)
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "Verification reservation %s abandoned without certifying a base.\n", args[0])
		return err
	}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime administration socket")
	return command
}

func newRuntimeVerificationPower(options *globalOptions, stop bool) *cobra.Command {
	var socket string
	var q machined.BaseVerificationStartRequest
	use, short := "start-verification-clone PLAN-ID MACHINE-ID", "Start one plan-owned complete verification clone without a network"
	if stop {
		use, short = "stop-verification-clone PLAN-ID MACHINE-ID", "Stop the exact plan-owned clone boot while retaining its verification fence"
	}
	command := &cobra.Command{Use: use, Short: short, Args: cobra.ExactArgs(2), Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, args []string) error {
		q.PlanID, q.MachineID = args[0], args[1]
		client := machined.NewClient(socket)
		defer client.Close()
		var a machined.LaunchAttempt
		var err error
		if stop {
			a, err = client.StopBaseVerificationClone(cmd.Context(), q)
		} else {
			a, err = client.StartBaseVerificationClone(cmd.Context(), q)
		}
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, a)
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "Verification clone %s: %s, isolated attempt %s.\n", q.MachineID, a.Stage, a.ID)
		return err
	}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime administration socket")
	command.Flags().StringVar(&q.StorageLayoutID, "storage-layout-id", "", "Expected complete source layout")
	_ = command.MarkFlagRequired("storage-layout-id")
	return command
}
