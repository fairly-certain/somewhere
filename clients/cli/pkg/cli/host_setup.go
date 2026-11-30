package cli

import (
	"fmt"
	"io"
	"os"
	"runtime"
	"slices"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/internal/dashboard"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
)

func hostSetupApplyCommand(provider, step string) string {
	return "sw --backend " + provider + " host setup --apply --yes --step " + step
}

// setupOptions are the step options host setup takes, each one step's own.
var setupOptions = []string{"capacity-gib", "state-quota-gib", "subnet", "mtu", "image-directory", "kernel-directory", "vmm-directory"}

// SetupCatalogStep describes one host setup step and its step-specific flags.
type SetupCatalogStep struct {
	ID      string
	Options []string
}

// firecrackerSetupCatalog mirrors runtimecli.FirecrackerSetupSteps() so the thin CLI can
// validate --step and step-specific flags before submitting to forged, without importing
// runtime packages. TestSetupCatalogMatchesFirecrackerProvider enforces parity.
var firecrackerSetupCatalog = []SetupCatalogStep{
	{ID: "prerequisites"},
	{ID: "bootstrap"},
	{ID: "storage", Options: []string{"capacity-gib", "state-quota-gib"}},
	{ID: "artifacts", Options: []string{"image-directory", "kernel-directory", "vmm-directory"}},
	{ID: "network", Options: []string{"subnet", "mtu"}},
	{ID: "credentials"},
	{ID: "ssh"},
	{ID: "gateway"},
	{ID: "seed"},
}

// FirecrackerSetupCatalog returns the host setup steps known to the CLI for Firecracker.
func FirecrackerSetupCatalog() []SetupCatalogStep {
	return firecrackerSetupCatalog
}

// setupCatalog is the selected kind's host setup steps, or, when it has none, every
// known kind's, so a misspelt step gets the same diagnosis on any host.
func setupCatalog(kind string) ([]SetupCatalogStep, bool) {
	if kind == backendFirecracker {
		return FirecrackerSetupCatalog(), true
	}
	return FirecrackerSetupCatalog(), false
}

func newHostSetup(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var step string
	var apply, yes, refresh bool
	command := &cobra.Command{Use: "setup", Short: "Check Linux readiness; apply one explicitly approved, retryable setup step", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		selectedBackend := resolveBackendName(options.backend, options.config.Backend, os.LookupEnv)
		catalog, owned := setupCatalog(selectedBackend)
		var steps []string
		var selected SetupCatalogStep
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
				return fmt.Errorf("--%s requires the %s setup step that takes it", name, selectedBackend)
			}
		}
		if !apply {
			args := map[string]any{"backend": selectedBackend}
			if options.configPath != "" {
				args["config_path"] = options.configPath
			}
			plan, err := submitSimpleOperation[dashboard.SetupPlan](cmd, daemon, capability.HostSetupCheckV1, args)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, plan)
			}
			return renderSetupPlan(cmd.OutOrStdout(), plan)
		}
		if !yes || step == "" {
			return clierror.New("SW_HOST_SETUP_APPROVAL_REQUIRED", "applying a setup step needs --step and --yes").
				WithHint("review the plan from sw host setup first, then approve one step").
				WithSuggestions(hostSetupApplyCommand(selectedBackend, "<step>"))
		}
		args := map[string]any{
			"step":    step,
			"backend": selectedBackend,
		}
		if options.configPath != "" {
			args["config_path"] = options.configPath
		}
		if refresh {
			args["refresh_db"] = true
		}
		if len(given) > 0 {
			args["options"] = given
		}
		result, err := submitSimpleOperation[struct {
			Step   string `json:"step"`
			Output string `json:"output"`
		}](cmd, daemon, capability.HostSetupApplyV1, args)
		if err != nil {
			return printRefusal(cmd, options.format, err)
		}
		if result.Output != "" {
			_, err = fmt.Fprintln(cmd.OutOrStdout(), result.Output)
			return err
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "Completed %s. Rerun sw host setup to check effective readiness.\n", step)
		return err
	}}
	command.Flags().StringVar(&step, "step", "", "One setup step from the selected provider checklist")
	command.Flags().BoolVar(&apply, "apply", false, "Apply one setup step instead of checking")
	command.Flags().BoolVar(&yes, "yes", false, "Approve the selected step")
	command.Flags().BoolVar(&refresh, "refresh-db", false, "For seed: explicitly replace its shared local database from QA")
	command.Flags().Uint32("capacity-gib", 0, "Firecracker storage: explicitly reviewed sparse pool capacity")
	command.Flags().Uint32("state-quota-gib", 0, "Firecracker storage: explicitly reviewed saved-memory quota")
	command.Flags().String("subnet", "", "Firecracker network: reviewed IPv4 /24, or choose a non-conflicting range")
	command.Flags().Uint32("mtu", 0, "Firecracker network: reviewed MTU, or derive from uplink")
	command.Flags().String("image-directory", "", "Firecracker artifacts: checked bootstrap image directory")
	command.Flags().String("kernel-directory", "", "Firecracker artifacts: checked kernel directory")
	command.Flags().String("vmm-directory", "", "Firecracker artifacts: checked VMM directory")
	return command
}

// renderSetupPlan prints the readiness checklist: each step's state in words,
// its detail, and for a step that is not ready the command that applies it.
func renderSetupPlan(out io.Writer, plan dashboard.SetupPlan) error {
	ready := 0
	for _, step := range plan.Steps {
		state := "not ready"
		if step.Ready {
			state = "ready"
			ready++
		}
		_, _ = fmt.Fprintf(out, "%-9s  %-11s  %s\n", state, step.ID, step.Title)
		if step.Detail != "" {
			_, _ = fmt.Fprintf(out, "           %s\n", step.Detail)
		}
		if !step.Ready && step.Command != "" {
			_, _ = fmt.Fprintf(out, "           run: %s\n", step.Command)
		}
	}
	if len(plan.Connectivity) > 0 {
		names := make([]string, 0, len(plan.Connectivity))
		for name := range plan.Connectivity {
			names = append(names, name)
		}
		slices.Sort(names)
		checks := make([]string, 0, len(names))
		for _, name := range names {
			result := "ok"
			if !plan.Connectivity[name] {
				result = "failed"
			}
			checks = append(checks, strings.ReplaceAll(name, "_", " ")+" "+result)
		}
		where := ""
		if plan.Guest != "" {
			where = " (guest checks on " + plan.Guest + ")"
		}
		_, _ = fmt.Fprintf(out, "\nchecks%s: %s\n", where, strings.Join(checks, ", "))
	}
	if plan.FreshLogin {
		_, _ = fmt.Fprintln(out, "\nThis login session predates its administration group membership; start a fresh login before applying steps.")
	}
	_, err := fmt.Fprintf(out, "\n%d of %d steps ready. Apply one with --step <id> --apply --yes after reviewing it.\n", ready, len(plan.Steps))
	return err
}
