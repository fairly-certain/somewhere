package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
)

// newProviderBenchCommand wires `forge provider bench` and `forge provider bench history`
// to the TypeScript benchmark harness in `testing/bench/src/cli.ts`.
func newProviderBenchCommand(options *globalOptions) *cobra.Command {
	var mode, tiers, history, coreSnap, fullSnap, sdkFlag string
	var parallel int
	var noRecord bool

	benchCmd := &cobra.Command{
		Use:   "bench [instance]",
		Short: "Run repeatable provider performance, ingress, and cost benchmarks",
		Long: "Runs the repeatable provider benchmark harness (testing/bench) against a configured provider instance,\n" +
			"measuring parallel boot time, REST exec RTT, edge HTTPS/HTTP2 load waterfall, wire compression,\n" +
			"and zero-leak teardown. Appends results to ~/.local/state/somewhere/benchmarks/<instance>.jsonl\n" +
			"and enforces rolling 7-day regression gates.",
		Args: cobra.MaximumNArgs(1),
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			instance := "boat"
			if len(args) == 1 && strings.TrimSpace(args[0]) != "" {
				instance = strings.TrimSpace(args[0])
			}
			benchArgs := buildProviderBenchArgs("run", instance, options.format == "json", providerBenchFlags{
				mode:         mode,
				tiers:        tiers,
				parallel:     parallel,
				history:      history,
				coreSnapshot: coreSnap,
				fullSnapshot: fullSnap,
				noRecord:     noRecord,
			})
			return runProviderBench(cmd.Context(), cmd.OutOrStdout(), cmd.ErrOrStderr(), sdkFlag, benchArgs)
		},
	}
	benchCmd.Flags().StringVar(&mode, "mode", "generic", "Benchmark mode: generic or fullstack")
	benchCmd.Flags().StringVar(&tiers, "tiers", "", "Comma-separated size tiers to benchmark (e.g. small,default,large)")
	benchCmd.Flags().IntVar(&parallel, "parallel", 0, "Number of parallel sandboxes to boot in generic mode")
	benchCmd.Flags().StringVar(&history, "history", "", "Explicit JSONL history file path")
	benchCmd.Flags().StringVar(&coreSnap, "core-snapshot", "", "Saved snapshot name for small/default tiers")
	benchCmd.Flags().StringVar(&fullSnap, "full-snapshot", "", "Saved snapshot name for large tier")
	benchCmd.Flags().BoolVar(&noRecord, "no-record", false, "Run without appending to the JSONL history file")
	benchCmd.Flags().StringVar(&sdkFlag, "sdk", "", "Somewhere checkout containing testing/bench (defaults to SOMEWHERE_SDK or cwd)")

	var histLimit int
	historyCmd := &cobra.Command{
		Use:   "history [instance]",
		Short: "Show recent benchmark runs and trendlines for a provider instance",
		Args:  cobra.MaximumNArgs(1),
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			instance := "boat"
			if len(args) == 1 && strings.TrimSpace(args[0]) != "" {
				instance = strings.TrimSpace(args[0])
			}
			benchArgs := buildProviderBenchArgs("history", instance, options.format == "json", providerBenchFlags{
				history: history,
				limit:   histLimit,
			})
			return runProviderBench(cmd.Context(), cmd.OutOrStdout(), cmd.ErrOrStderr(), sdkFlag, benchArgs)
		},
	}
	historyCmd.Flags().IntVar(&histLimit, "limit", 15, "Maximum number of recent runs to show")
	historyCmd.Flags().StringVar(&history, "history", "", "Explicit JSONL history file path")
	historyCmd.Flags().StringVar(&sdkFlag, "sdk", "", "Somewhere checkout containing testing/bench")

	benchCmd.AddCommand(historyCmd)
	return benchCmd
}

type providerBenchFlags struct {
	mode         string
	tiers        string
	parallel     int
	history      string
	coreSnapshot string
	fullSnapshot string
	noRecord     bool
	limit        int
}

func buildProviderBenchArgs(subcmd, instance string, asJSON bool, f providerBenchFlags) []string {
	args := []string{subcmd, "--instance", instance}
	if subcmd == "run" {
		if f.mode != "" {
			args = append(args, "--mode", f.mode)
		}
		if f.tiers != "" {
			args = append(args, "--tiers", f.tiers)
		}
		if f.parallel > 0 {
			args = append(args, "--parallel", strconv.Itoa(f.parallel))
		}
		if f.coreSnapshot != "" {
			args = append(args, "--core-snapshot", f.coreSnapshot)
		}
		if f.fullSnapshot != "" {
			args = append(args, "--full-snapshot", f.fullSnapshot)
		}
		if f.noRecord {
			args = append(args, "--no-record")
		}
	} else if f.limit > 0 {
		args = append(args, "--limit", strconv.Itoa(f.limit))
	}
	if f.history != "" {
		args = append(args, "--history", f.history)
	}
	if asJSON {
		args = append(args, "--json")
	}
	return args
}

func locateBenchEntry(sdkFlag string) (string, error) {
	if root, err := sdkCheckout(sdkFlag); err == nil {
		entry := filepath.Join(root, "testing", "bench", "src", "cli.ts")
		if fileExists(entry) {
			return entry, nil
		}
	}
	if cwd, err := os.Getwd(); err == nil {
		if root, ok := forgeCheckout(cwd); ok {
			entry := filepath.Join(root, "testing", "bench", "src", "cli.ts")
			if fileExists(entry) {
				return entry, nil
			}
		}
	}
	return "", fmt.Errorf("could not locate testing/bench/src/cli.ts; pass --sdk or run from a Somewhere checkout")
}

func runProviderBench(ctx context.Context, stdout, stderr io.Writer, sdkFlag string, benchArgs []string) error {
	bunBin, err := findBun()
	if err != nil {
		return err
	}
	entry, err := locateBenchEntry(sdkFlag)
	if err != nil {
		return err
	}
	argv := append([]string{"run", entry}, benchArgs...)
	//nolint:forbidigo // debt(process): invokes Bun benchmark harness testing/bench/src/cli.ts
	cmd := exec.CommandContext(ctx, bunBin, argv...) // #nosec G204 -- bun executable and checkout-local bench entrypoint.
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	return cmd.Run()
}
