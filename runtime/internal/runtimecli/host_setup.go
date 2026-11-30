package runtimecli

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/runtime/internal/backend"
	"github.com/fairly-certain/somewhere/runtime/internal/gateway"
	"github.com/fairly-certain/somewhere/runtime/internal/hostprereq"
	"github.com/fairly-certain/somewhere/runtime/internal/onboarding"
	"github.com/spf13/cobra"
)

var setupOptions = []string{"capacity-gib", "state-quota-gib", "subnet", "mtu", "image-directory", "kernel-directory", "vmm-directory"}

func setupCatalog(kind string) ([]SetupStep, bool) {
	if kind == backend.Firecracker {
		return FirecrackerSetupSteps(), true
	}
	return FirecrackerSetupSteps(), false
}

func setupSettings(options *globalOptions) onboarding.Settings {
	cfg := options.config
	selected := backend.Resolve(options.backend, cfg.Backend, runtime.GOOS, os.LookupEnv, exec.LookPath)
	s := onboarding.Settings{
		Backend: selected.Name,
		Runtime: onboarding.FirecrackerSettings{
			ImportedBaseGenerations: cfg.Firecracker.ImportedBaseGenerations,
			Socket:                  cfg.Firecracker.Socket,
			HostAddress:             cfg.Firecracker.HostAddress,
			ImageSHA256:             cfg.Firecracker.Base.ImageSHA256,
			KernelSHA256:            cfg.Firecracker.Base.KernelSHA256,
			VMMSHA256:               cfg.Firecracker.Base.VMMSHA256,
		},
		Prerequisites: func(ctx context.Context) (bool, string) {
			result := hostprereq.Check(ctx, runner.ExecRunner{})
			return result.Ready, result.Detail
		},
	}
	if home, err := os.UserHomeDir(); err == nil {
		cfg.Backend = selected.Name
		route := gateway.New(runner.ExecRunner{}, gatewayConfig(cfg, home))
		route.HTTPProbe = gateway.ReusingHTTPProbe()
		s.GatewayMode = func(ctx context.Context) (string, error) { return route.Mode(ctx), nil }
	}
	return s
}

func newHostSetup(options *globalOptions) *cobra.Command {
	var step string
	var apply, yes, refresh bool
	command := &cobra.Command{Use: "setup", Short: "Check Linux readiness; apply one explicitly approved, retryable setup step", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		settings := setupSettings(options)
		catalog, owned := setupCatalog(settings.Backend)
		var steps []string
		var selected SetupStep
		for _, item := range catalog {
			steps = append(steps, item.ID)
			if item.ID == step {
				selected = item
			}
		}
		if apply && step != "" && !slices.Contains(steps, step) {
			return clierror.New("SW_HOST_SETUP_STEP_INVALID", fmt.Sprintf("unknown setup step %q", step)).
				WithHint("steps are " + strings.Join(steps, ", "))
		}
		if runtime.GOOS != "linux" {
			return clierror.New("SW_HOST_SETUP_UNSUPPORTED", "sw host setup prepares a Linux host, and this is "+runtime.GOOS)
		}
		given := map[string]string{}
		for _, name := range setupOptions {
			if flag := cmd.Flags().Lookup(name); flag != nil && flag.Changed {
				given[name] = flag.Value.String()
			}
		}
		for name := range given {
			if !owned || step != selected.ID || !slices.Contains(selected.Options, name) {
				return fmt.Errorf("--%s requires the %s setup step that takes it", name, settings.Backend)
			}
		}
		if refresh {
			given["refresh-db"] = "true"
		}
		plan, err := onboarding.Check(cmd.Context(), runner.ExecRunner{}, settings)
		if err != nil {
			return err
		}
		if !apply {
			return output.Encode(cmd.OutOrStdout(), output.JSON, plan)
		}
		if !yes || step == "" {
			return clierror.New("SW_HOST_SETUP_APPROVAL_REQUIRED", "applying a setup step needs --step and --yes")
		}
		bootstrapReady := false
		for _, item := range plan.Steps {
			if item.ID == "bootstrap" {
				bootstrapReady = item.Ready
			}
		}
		if step != "bootstrap" && step != "prerequisites" && !bootstrapReady && !plan.FreshLogin {
			return clierror.New("SW_HOST_SETUP_BOOTSTRAP_REQUIRED", "step "+step+" needs bootstrap and a fresh login first")
		}
		if plan.FreshLogin {
			return clierror.New("SW_HOST_SESSION_STALE", "this login session predates its "+plan.AdminGroup+" membership")
		}
		for _, name := range selected.Required {
			if _, ok := given[name]; !ok {
				return fmt.Errorf("the %s setup step %s needs --%s explicitly", settings.Backend, step, name)
			}
		}
		for _, item := range plan.Steps {
			if slices.Contains(selected.Needs, item.ID) && !item.Ready {
				return fmt.Errorf("the %s setup step %s requires setup step %s: %s", settings.Backend, step, item.ID, item.Detail)
			}
		}
		if selected.Shared {
			err = applySharedSetup(cmd, step, refresh)
		} else {
			err = prepareHost(cmd, settings.Backend, options.config, SetupRequest{Step: step, Options: given, In: cmd.InOrStdin(), Out: cmd.OutOrStdout(), Err: cmd.ErrOrStderr()})
		}
		if err != nil {
			return err
		}
		home, err := hostHome()
		if err != nil {
			return err
		}
		if err = onboarding.Record(onboarding.CheckpointDirectory(home), step); err != nil {
			return err
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "Completed %s. Rerun sw host setup to check effective readiness.\n", step)
		return err
	}}
	command.Flags().StringVar(&step, "step", "", "One setup step from the selected provider checklist")
	command.Flags().BoolVar(&apply, "apply", false, "Apply one setup step instead of checking")
	command.Flags().BoolVar(&yes, "yes", false, "Approve the selected step")
	command.Flags().BoolVar(&refresh, "refresh-db", false, "For seed: explicitly replace its shared local database")
	command.Flags().Uint32("capacity-gib", 0, "Firecracker storage: explicitly reviewed sparse pool capacity")
	command.Flags().Uint32("state-quota-gib", 0, "Firecracker storage: explicitly reviewed saved-memory quota")
	command.Flags().String("subnet", "", "Firecracker network: reviewed IPv4 /24, or choose a non-conflicting range")
	command.Flags().Uint32("mtu", 0, "Firecracker network: reviewed MTU, or derive from uplink")
	command.Flags().String("image-directory", "", "Firecracker artifacts: checked bootstrap image directory")
	command.Flags().String("kernel-directory", "", "Firecracker artifacts: checked kernel directory")
	command.Flags().String("vmm-directory", "", "Firecracker artifacts: checked VMM directory")
	return command
}

func prepareHost(cmd *cobra.Command, kind string, cfg config.Config, request SetupRequest) error {
	if !backend.ValidName(kind) {
		return backend.Invalid(kind)
	}
	if kind != backend.Firecracker || runtime.GOOS != "linux" {
		return backend.Unsupported(kind)
	}
	self, _ := os.Executable()
	return prepareFirecrackerHost(cmd.Context(), runner.ExecRunner{}, self, cfg, request)
}

func resolveSomewhereBinary() string {
	if self, err := os.Executable(); err == nil {
		for _, name := range []string{"somewhere", "sw"} {
			candidate := filepath.Join(filepath.Dir(self), name)
			if info, statErr := os.Stat(candidate); statErr == nil && !info.IsDir() {
				return candidate
			}
		}
	}
	for _, name := range []string{"somewhere", "sw"} {
		if found, err := exec.LookPath(name); err == nil {
			return found
		}
	}
	return "somewhere"
}

func applySharedSetup(cmd *cobra.Command, step string, refresh bool) error {
	cliBin := resolveSomewhereBinary()
	switch step {
	case "credentials":
		_, err := (runner.ExecRunner{}).Run(cmd.Context(), runner.Command{Name: cliBin, Args: []string{"secrets", "sync"}, Stdout: cmd.OutOrStdout(), Stderr: cmd.ErrOrStderr()})
		return err
	case "ssh":
		_, err := (runner.ExecRunner{}).Run(cmd.Context(), runner.Command{Name: cliBin, Args: []string{"machine", "ssh-config", "--write"}, Stdout: cmd.OutOrStdout(), Stderr: cmd.ErrOrStderr()})
		return err
	case "gateway":
		_, err := (runner.ExecRunner{}).Run(cmd.Context(), runner.Command{Name: cliBin, Args: []string{"gateway", "start"}, Stdout: cmd.OutOrStdout(), Stderr: cmd.ErrOrStderr()})
		return err
	case "seed":
		args := []string{"machine", "refresh", "base"}
		if refresh {
			args = append(args, "--refresh-db")
		}
		_, err := (runner.ExecRunner{}).Run(cmd.Context(), runner.Command{Name: cliBin, Args: args, Stdout: cmd.OutOrStdout(), Stderr: cmd.ErrOrStderr()})
		return err
	default:
		return clierror.New("SW_HOST_SETUP_STEP_INVALID", fmt.Sprintf("unknown setup step %q", step))
	}
}
