package runtimecli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/runtime/internal/backend"
	"github.com/fairly-certain/somewhere/runtime/internal/baserefresh"
	"github.com/spf13/cobra"
)

func newMachineBase(options *globalOptions) *cobra.Command {
	command := &cobra.Command{Use: "base", Short: "Inspect base freshness and select retained imported generations", Args: cobra.NoArgs}
	selection := func() (baserefresh.Selection, error) {
		if runtime.GOOS != "linux" || options.config.Backend == backend.Apple || options.backend == backend.Apple {
			return baserefresh.Selection{}, errors.New("base freshness and generation rollback require the local Firecracker host")
		}
		home, err := os.UserHomeDir()
		return baserefresh.Selection{Home: home, ExplicitConfig: options.configPath}, err
	}
	var check bool
	status := &cobra.Command{Use: "status", Short: "Read cached base evidence without starting a guest", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		s, err := selection()
		if err != nil {
			return err
		}
		result, err := s.Status(cmd.Context(), check)
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, result)
		}
		if _, err := fmt.Fprintf(cmd.OutOrStdout(), "%s base %s: %s\n", result.SourceKind, result.GenerationID, result.State); err != nil {
			return err
		}
		return writeGenerationLiveness(cmd.OutOrStdout(), result)
	}}
	status.Flags().BoolVar(&check, "check-remotes", false, "Explicitly compare bounded GitLab observations with this generation's manifest")
	history := &cobra.Command{Use: "history", Short: "List all admitted imported generations and retained refresh evidence", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		s, err := selection()
		if err != nil {
			return err
		}
		result, err := s.History(cmd.Context())
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, result)
		}
		for i, item := range result {
			selected := ""
			if i == 0 {
				selected = " (imported head)"
			}
			if _, err := fmt.Fprintf(cmd.OutOrStdout(), "%s%s: %s\n", item.GenerationID, selected, item.State); err != nil {
				return err
			}
		}
		return nil
	}}
	rollback := &cobra.Command{Use: "rollback <generation-id>", Short: "Select an admitted generation for future ticket clones", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		s, err := selection()
		if err != nil {
			return err
		}
		result, err := s.Rollback(cmd.Context(), args[0])
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, result)
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "Selected imported base %s for future clones.\n", result.GenerationID)
		return err
	}}
	command.AddCommand(status, history, rollback)
	return command
}

func writeGenerationLiveness(w io.Writer, result baserefresh.Summary) error {
	if result.GenerationsError != "" {
		_, err := fmt.Fprintf(w, "generation storage: not checked (%s)\n", result.GenerationsError)
		return err
	}
	for _, g := range result.Generations {
		line := "generation " + g.GenerationID + ": live"
		if problem := g.Problem(); problem != "" {
			line = "DEAD " + problem
		}
		if g.PublicationID != "" {
			line += " (published base " + g.PublicationID + ")"
		}
		if _, err := fmt.Fprintln(w, line); err != nil {
			return err
		}
	}
	return nil
}
