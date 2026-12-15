package runtimecli

import (
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/updater"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/spf13/cobra"
)

func newInternalCommand() *cobra.Command {
	command := &cobra.Command{
		Use:         "internal",
		Hidden:      true,
		Args:        cobra.NoArgs,
		Annotations: map[string]string{skipConfigAnnotation: "true"},
	}
	platform := ""
	verify := &cobra.Command{
		Use:         "verify-release-binary <path>",
		Hidden:      true,
		Args:        cobra.ExactArgs(1),
		Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(_ *cobra.Command, args []string) error {
			if platform == "" {
				return clierror.New("SW_UPDATE_PLATFORM_REQUIRED", "release binary verification requires --platform")
			}
			return updater.VerifyReleaseRuntimeBinary(args[0], platform)
		},
	}
	verify.Flags().StringVar(&platform, "platform", "", "Expected release platform")
	command.AddCommand(verify)
	receiverPlatform := ""
	receiver := &cobra.Command{
		Use: "verify-bootstrap-receiver <path>", Hidden: true, Args: cobra.ExactArgs(1),
		Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(_ *cobra.Command, args []string) error {
			return updater.VerifyBootstrapReceiver(args[0], receiverPlatform)
		},
	}
	receiver.Flags().StringVar(&receiverPlatform, "platform", "", "Expected Linux bootstrap platform")
	command.AddCommand(receiver)
	command.AddCommand(newInternalHostRole())
	guestPlatform := ""
	guest := &cobra.Command{
		Use: "verify-release-guest-agent <path>", Hidden: true, Args: cobra.ExactArgs(1),
		Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(_ *cobra.Command, args []string) error {
			return updater.VerifyReleaseGuestAgent(args[0], guestPlatform)
		},
	}
	guest.Flags().StringVar(&guestPlatform, "platform", "", "Expected Linux guest control platform")
	command.AddCommand(guest)

	command.AddCommand(newInternalMachined())
	var stateDir string
	launch := &cobra.Command{Use: "vmm-launch ID", Hidden: true, Args: cobra.ExactArgs(1), Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(_ *cobra.Command, args []string) error { return machined.RunVMM(stateDir, args[0]) }}
	launch.Flags().StringVar(&stateDir, "state-dir", machined.DefaultStateDir, "Private system runtime state")
	capture := &cobra.Command{Use: "vmm-console", Hidden: true, Args: cobra.NoArgs, Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(_ *cobra.Command, _ []string) error { return machined.CaptureBootOutput() }}
	var exitStateDir string
	exitCapture := &cobra.Command{Use: "vmm-exit ID", Hidden: true, Args: cobra.ExactArgs(1), Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(_ *cobra.Command, args []string) error { return machined.RecordVMMExit(exitStateDir, args[0]) }}
	exitCapture.Flags().StringVar(&exitStateDir, "state-dir", machined.DefaultStateDir, "Private system runtime state")
	command.AddCommand(launch, capture, exitCapture)

	command.AddCommand(newInternalGuestExec(), newInternalReceive(false), newInternalReceive(true), newInternalSend(false), newInternalSend(true))
	command.AddCommand(newInternalMaterializeBaseInputs(false), newInternalMaterializeBaseInputs(true))
	command.AddCommand(newInternalProvisionBaseBuild())
	command.AddCommand(newInternalInspectBuildWork(false), newInternalInspectBuildWork(true), newInternalRunPublicBuildGuest())
	command.AddCommand(newInternalProvisionBaseData())
	for _, operation := range []string{"inspect-public-data-inputs", "provision-public-base-data", "execute-public-base-data"} {
		command.AddCommand(newInternalPublicData(operation))
	}
	command.AddCommand(newInternalCloneProbe(), newInternalCloneRepositoryProbe(false), newInternalCloneRepositoryProbe(true), newInternalCloneInputReview("inspect-clone-inputs"), newInternalCloneInputReview("inspect-probe-inputs"), newInternalCloneInspection(false), newInternalCloneInspection(true))
	command.AddCommand(newInternalPrepareApplicationBuilder(), newInternalInspectSealingInputs(), newInternalVerifySealingData(false), newInternalVerifySealingData(true))
	return command
}
