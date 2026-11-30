package runtimecli

import (
	"fmt"
	"os"
	"os/user"
	"runtime"
	"strconv"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/fairly-certain/somewhere/runtime/internal/runtimeimage"
	"github.com/fairly-certain/somewhere/runtime/internal/temporaryaccess"
	"github.com/spf13/cobra"
)

func newHostRuntime(options *globalOptions) *cobra.Command {
	command := &cobra.Command{Use: "runtime", Short: "Inspect the local Forge host runtime", Args: cobra.NoArgs}
	var socket string
	status := &cobra.Command{
		Use: "status", Short: "Read runtime protocol and available capabilities", Args: cobra.NoArgs,
		Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			client := machined.NewClient(socket)
			defer client.Close()
			result, err := client.Status(cmd.Context())
			if err != nil {
				return err
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, result)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Local runtime protocol %d, registry schema %d, capabilities: %v\n", result.Protocol, result.RegistrySchema, result.Capabilities)
			return err
		},
	}
	status.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime Unix socket")
	command.AddCommand(status, newRuntimePrerequisites(options), newRuntimeReleaseInfo(options))
	command.AddCommand(newRuntimeDefine(options, "prepare-builder"), newRuntimeBuilderStorage(options))
	command.AddCommand(newRuntimeGuestIdentities(options), newRuntimeSSHKnownHosts(runner.ExecRunner{}))
	command.AddCommand(newRuntimeCheckpointStorage(options), newRuntimeDiskGenerations(options), newRuntimeGenerationLiveness(options), newRuntimeGenerationClone(options, false), newRuntimeGenerationClone(options, true))
	command.AddCommand(newRuntimeGenerationRetirementReview(options), newRuntimeGenerationRetirement(options, false), newRuntimeGenerationRetirement(options, true), newRuntimeGenerationRetirements(options))
	command.AddCommand(newRuntimePrepareDataVolume(options), newRuntimeDataVolumes(options))
	command.AddCommand(newRuntimePublishStorageLayout(options), newRuntimeStorageLayouts(options), newRuntimeStorageHead(options))
	command.AddCommand(newRuntimeBaseInputs(options, false), newRuntimeBaseInputs(options, true), newRuntimeApplicationRefresh(options))
	command.AddCommand(newRuntimePrepareBaseBuild(options), newRuntimeProvisionBaseBuild(options))
	command.AddCommand(newRuntimeReviewBuildWork(options), newRuntimePreparePublicBuild(options), newRuntimeProvisionPublicBuild(options), newRuntimePublicBuilds(options))
	command.AddCommand(newRuntimePreparePublicData(options), newRuntimeProvisionPublicData(options), newRuntimePublicData(options))
	command.AddCommand(newRuntimeBaseData(options, false), newRuntimeBaseData(options, true))
	command.AddCommand(newRuntimeProvisionBaseData(options))
	command.AddCommand(newRuntimeSealingInputs(options, false), newRuntimeSealingInputs(options, true), newRuntimePreparePublicSealing(options))
	command.AddCommand(newRuntimeBaseGeneration(options, false), newRuntimeBaseGeneration(options, true), newRuntimeVerificationClone(options))
	command.AddCommand(newRuntimeBasePublication(options, false), newRuntimeBasePublication(options, true), newRuntimeApplicationBase(options), newRuntimePublishedClone(options))
	command.AddCommand(newRuntimeInstall(options), newRuntimeDefine(options, "define"), newRuntimeDefine(options, "create"), newRuntimeDefine(options, "define-builder"), newRuntimeMachines(options), newRuntimeStorage(options), newRuntimePrepareDisk(options), newRuntimeDisks(options))
	command.AddCommand(newRuntimeNetwork(options), newRuntimePrepareNetwork(options), newRuntimePrepareIdentity(options), newRuntimeIdentities(options), newRuntimeLaunchReview(options), newRuntimeCanary(options, false), newRuntimeCanary(options, true), newRuntimeLaunches(options), newRuntimeColdAction(options, false), newRuntimeColdAction(options, true), newRuntimeGuestExec(), newRuntimeUpload("push-file"), newRuntimeUpload("push-directory"), newRuntimeUpload("push-credential"))
	command.AddCommand(newRuntimeBuilderPreparation(options, false), newRuntimeBuilderPreparation(options, true))
	command.AddCommand(newRuntimeApplicationPreparation(options), newRuntimeConfigureInstance(options))
	command.AddCommand(newRuntimeBaseCampaign(options, false), newRuntimeBaseCampaign(options, true), newRuntimeVerificationPower(options, false), newRuntimeVerificationPower(options, true), newRuntimeBaseVerification(options, false), newRuntimeBaseVerification(options, true), newRuntimeVerificationBoot(options, false), newRuntimeVerificationBoot(options, true), newRuntimeVerificationAbandon(options, false), newRuntimeVerificationAbandon(options, true))
	command.AddCommand(newRuntimeBaseInspection(options, false), newRuntimeBaseInspection(options, true))
	for _, operation := range []string{"base-probes", "base-probe-challenges", "base-verification-releases", "probe-base-verification-boot", "release-base-verification-boot"} {
		command.AddCommand(newRuntimeBaseProbe(options, operation))
	}
	command.AddCommand(newRuntimeBuilderCapture(options, false), newRuntimeBuilderCapture(options, true))
	command.AddCommand(newRuntimeMemoryCleanups(options), newRuntimeFileCleanups(options), newRuntimeCleanupFiles(options), newRuntimeNetworkCleanups(options), newRuntimeCleanupNetwork(options), newRuntimeStorageCleanups(options), newRuntimeCleanupStorage(options), newRuntimeAccountCleanups(options), newRuntimeCleanupAccount(options), newRuntimeMachineRetirements(options), newRuntimeRetireMachine(options), newRuntimeDestroy(options), newRuntimeSuspend(options), newRuntimeSuspensions(options), newRuntimeAbandonSuspension(options), newRuntimeResume(options), newRuntimeResumes(options))
	command.AddCommand(newRuntimeProcessRetirements(options), newRuntimeRetireProcesses(options))
	command.AddCommand(newRuntimeDestructionReservations(options), newRuntimeDestructionAction(options, false), newRuntimeDestructionAction(options, true))
	command.AddCommand(newRuntimeBuilderSeals(options), newRuntimeBuilderSealAction(options, false), newRuntimeBuilderSealAction(options, true))
	command.AddCommand(newRuntimeObservations(options), newRuntimeBootLog(options), newRuntimeExitStatus(options), newRuntimeInspectBuilder(options))
	command.AddCommand(newRuntimeRootCheckpoints(options, false), newRuntimeRootCheckpoints(options, true))
	command.AddCommand(newRuntimeRestoreRoot(options), newRuntimeRootRestores(options, false), newRuntimeRootRestores(options, true))
	for _, operation := range []string{"persistent-storage", "portable-exports", "review-checkpoint-export", "export-checkpoint", "review-storage-export", "export-storage", "download-portable-export"} {
		command.AddCommand(newRuntimeCheckpointExport(options, operation))
	}
	command.AddCommand(newRuntimePortableImport(options, false), newRuntimePortableImport(options, true))
	for _, operation := range []string{"application-restores", "admit-application-restore", "portable-restores", "review-portable-restore", "restore-portable-backup", "stop-portable-restore", "portable-restore-cancellations", "cancel-portable-restore"} {
		command.AddCommand(newRuntimePortableRestore(options, operation))
	}
	for _, operation := range []string{"pack-portable-backup", "verify-portable-backup", "unpack-portable-backup"} {
		command.AddCommand(newRuntimePortableBackup(options, operation))
	}
	command.AddCommand(newRuntimeBuildImage(options), newRuntimeVerifyImage(options))
	command.AddCommand(newRuntimeBuildKernel(options), newRuntimeVerifyKernel(options))
	command.AddCommand(newRuntimeImport(options, runtimeimage.ImageKind), newRuntimeImport(options, runtimeimage.KernelKind), newRuntimeArtifacts(options), newRuntimeArtifactImports(options))
	command.AddCommand(newRuntimeImport(options, runtimeimage.VMMKind), newRuntimePrepareVMM(options), newRuntimeVerifyVMM(options), newRuntimeVMMStatus(options))
	return command
}

func newRuntimeInstall(options *globalOptions) *cobra.Command {
	var apply bool
	var username string
	command := &cobra.Command{
		Use: "install", Short: "Review or install the pinned Linux host management service", Args: cobra.NoArgs,
		Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			if runtime.GOOS != "linux" {
				return fmt.Errorf("the Forge host runtime requires Linux")
			}
			if options.format != output.Table {
				return fmt.Errorf("runtime installation streams its plan and progress, use --output table")
			}
			return runRuntimeInstall(cmd, apply, username)
		},
	}
	command.Flags().BoolVar(&apply, "apply", false, "Install the reviewed system service using local administrative access")
	command.Flags().StringVar(&username, "user", "", "User to add to sw-admin (default: invoking user)")
	return command
}

func runRuntimeInstall(cmd *cobra.Command, apply bool, username string) error {
	binary, err := os.Executable()
	if err != nil {
		return err
	}
	return installFirecrackerRuntime(cmd.Context(), runner.ExecRunner{}, binary, apply, username, SetupRequest{In: cmd.InOrStdin(), Out: cmd.OutOrStdout(), Err: cmd.ErrOrStderr()})
}

func newInternalMachined() *cobra.Command {
	options := machined.Options{StateDir: machined.DefaultStateDir, Socket: machined.DefaultSocket}
	command := &cobra.Command{
		Use: "machined", Short: "Run the system Forge host runtime", Hidden: true, Args: cobra.NoArgs,
		Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			if runtime.GOOS != "linux" || os.Geteuid() != 0 {
				return fmt.Errorf("the Forge host runtime must run as a Linux system service")
			}
			group, err := user.LookupGroup(machined.AdminGroup)
			if err != nil {
				return fmt.Errorf("runtime administration group %s is not configured: %w", machined.AdminGroup, err)
			}
			options.GroupID, err = strconv.Atoi(group.Gid)
			if err != nil {
				return fmt.Errorf("invalid runtime administration group: %w", err)
			}
			if err := machined.CheckHostMountNamespace(); err != nil {
				return err
			}
			if err := temporaryaccess.ProtectProcess(); err != nil {
				return err
			}
			return machined.Serve(cmd.Context(), options)
		},
	}
	command.Flags().StringVar(&options.StateDir, "state-dir", options.StateDir, "Private system runtime state directory")
	command.Flags().StringVar(&options.Socket, "socket", options.Socket, "Group-protected runtime Unix socket")
	return command
}
