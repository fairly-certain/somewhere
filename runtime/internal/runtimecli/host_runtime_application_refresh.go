package runtimecli

import (
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/updater"
	"github.com/fairly-certain/somewhere/runtime/internal/backend"
	"github.com/fairly-certain/somewhere/runtime/internal/baseinputs"
	"github.com/fairly-certain/somewhere/runtime/internal/baserefresh"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/spf13/cobra"
)

// delivery is empty for the host mirror, or bundles when the operator chose them.
func applicationBaseRefreshService(cfg config.Config, home string, progress io.Writer, reuse bool, explicit string, delivery baseinputs.Delivery) baserefresh.Service {
	cfg.Backend = backend.Firecracker
	base := cfg.Firecracker.Base
	companion := base.Companion
	if companion == "" {
		companion, _ = os.Executable()
	}
	if companion != "" && !filepath.IsAbs(companion) {
		companion, _ = filepath.Abs(companion)
	}
	credentialFile := cfg.Paths.EnvFile
	if credentialFile != "" && !filepath.IsAbs(credentialFile) {
		credentialFile, _ = filepath.Abs(credentialFile)
	}
	route := gatewayConfig(cfg, home)
	route.StateDir = filepath.Join(home, ".local", "state", "somewhere", "runtime-gateway")
	settings := baserefresh.Settings{
		Socket: cfg.Firecracker.Socket, GitLabURL: cfg.GitLab.SSHBaseURL, Companion: companion,
		CredentialFile: credentialFile, Guest: cfg.Guest().Applied(), Gateway: route,
		Builder:       machined.MachineSpec{CPUs: baseResource(cfg.Firecracker.CPUs), MemoryMiB: baseResource(cfg.Firecracker.MemoryMiB), DiskGiB: baseResource(base.RootGiB), ImageSHA256: base.ImageSHA256, KernelSHA256: base.KernelSHA256, VMMSHA256: base.VMMSHA256},
		Data:          []machined.BuilderStorageDisk{{Key: "database", CapacityBytes: int64(base.DatabaseGiB) << 30}, {Key: "containers", CapacityBytes: int64(base.ContainersGiB) << 30}},
		InputDelivery: delivery,
	}
	if reuse {
		settings.Companion = resolveSeedCompanion(settings.Companion)
		generation := ""
		if len(cfg.Firecracker.ImportedBaseGenerations) > 0 {
			generation = cfg.Firecracker.ImportedBaseGenerations[0]
		}
		settings.Retained = &baserefresh.RetainedSettings{GenerationID: generation, ExplicitConfig: explicit}
		settings.Retained.GuestDocument = string(cfg.Guest().Document())
		settings.CredentialFile = ""
	} else if base.ProvisionArchive != "" {
		settings.Provision = &baseinputs.ProvisionSource{Path: base.ProvisionArchive}
		settings.CredentialFile = base.CredentialFile
	}
	return baserefresh.New(home, settings, progress)
}

// resolveSeedCompanion locates a verified sw/somewhere CLI binary for code-only
// base refresh when [firecracker.base].companion is pinned to sw-machined (which
// is required for public --refresh-db builds, whereas seed refresh installs the
// CLI companion inside the guest).
func resolveSeedCompanion(configured string) string {
	platform := "linux-" + runtime.GOARCH
	if configured != "" && updater.VerifyReleaseBinary(configured, platform) == nil {
		return configured
	}
	candidates := make([]string, 0, 4)
	if exe, err := os.Executable(); err == nil && exe != "" {
		dir := filepath.Dir(exe)
		candidates = append(candidates, filepath.Join(dir, "sw"), filepath.Join(dir, "somewhere"))
	}
	for _, name := range []string{"sw", "somewhere"} {
		if path, err := exec.LookPath(name); err == nil && path != "" {
			candidates = append(candidates, path)
		}
	}
	for _, candidate := range candidates {
		if abs, err := filepath.Abs(candidate); err == nil {
			candidate = abs
		}
		if updater.VerifyReleaseBinary(candidate, platform) == nil {
			return candidate
		}
	}
	return configured
}

func baseResource(value int) uint32 {
	if value < 0 || value > math.MaxUint32 {
		return 0
	}
	return uint32(value)
}

func newRuntimeApplicationRefresh(options *globalOptions) *cobra.Command {
	var resume, dryRun, refreshDB, newOperation bool
	var socket, inputDelivery, campaign string
	command := &cobra.Command{Use: "refresh-application-base", Short: "Build, prepare data, seal and verify a new application base before expected-head publication", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		home, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		cfg := options.config
		if socket != "" {
			cfg.Firecracker.Socket = socket
		}
		delivery, err := baseinputs.ParseDelivery(inputDelivery)
		if err != nil {
			return err
		}
		if delivery == baseinputs.DeliverMirror {
			delivery = ""
		}
		gate, err := baserefresh.ParseCampaign(campaign)
		if err != nil {
			return clierror.New("SW_BASE_CAMPAIGN_INVALID", err.Error())
		}
		refresh := applicationBaseRefreshService(cfg, home, cmd.ErrOrStderr(), !refreshDB, options.configPath, delivery)
		if options.verbose {
			refresh = refresh.WithRequestTimes(cmd.ErrOrStderr())
		}
		result, err := refresh.Run(cmd.Context(), baserefresh.Options{Resume: resume, DryRun: dryRun, NewOperation: newOperation, Gate: gate})
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, result)
		}
		if result.GenerationID != "" || result.DataPolicy == "reuse" {
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Code-only base refresh %s: generation %s (dry run: %t, outcome: %s).\n", result.OperationID, result.GenerationID, result.DryRun, result.Outcome)
			return err
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "Application base refresh %s: publication %s, gate %s (dry run: %t).\n", result.OperationID, result.PublicationID, result.Gate, result.DryRun)
		return err
	}}
	command.Flags().BoolVar(&refreshDB, "refresh-db", false, "Explicitly prepare the new base's local database from QA")
	command.Flags().StringVar(&campaign, "campaign", "", "Verification before publication with --refresh-db: local (default for a new operation; one clone, one boot) or full (two clones, write and cold persistence boots); a retained operation keeps its gate")
	command.Flags().BoolVar(&resume, "resume", false, "Resume or replay the retained operation, including an acknowledged publication, and stop if the runtime says it cannot continue (an unpublished operation resumes by default and starts anew only then)")
	command.Flags().BoolVar(&newOperation, "new-operation", false, "Start a distinct intent even when the retained one can continue; retains all prior work and does not stop or remove prior native resources")
	command.MarkFlagsMutuallyExclusive("resume", "new-operation")
	command.Flags().BoolVar(&dryRun, "dry-run", false, "Review the retained or proposed operation without creating workflow state or native resources")
	command.Flags().StringVar(&socket, "socket", "", "Override the configured local runtime socket for a new operation")
	command.Flags().StringVar(&inputDelivery, "input-delivery", string(baseinputs.DeliverMirror), "For a new operation: mirror (the builder fetches the pinned commits from the host mirror service) or bundles (capture full-history bundles, when the mirror service is down)")
	return command
}
