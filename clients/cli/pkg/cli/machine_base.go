package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
)

type baseGenerationObject struct {
	Role string `json:"role" yaml:"role"`
	ID   string `json:"id" yaml:"id"`
	GUID string `json:"guid,omitempty" yaml:"guid,omitempty"`
}

type baseGenerationLiveness struct {
	GenerationID  string                 `json:"generation_id" yaml:"generation_id"`
	Stage         string                 `json:"stage,omitempty" yaml:"stage,omitempty"`
	PublicationID string                 `json:"publication_id,omitempty" yaml:"publication_id,omitempty"`
	Live          bool                   `json:"live" yaml:"live"`
	Reason        string                 `json:"reason,omitempty" yaml:"reason,omitempty"`
	Missing       []baseGenerationObject `json:"missing,omitempty" yaml:"missing,omitempty"`
}

func (g baseGenerationLiveness) problem() string {
	if g.Live {
		return ""
	}
	if len(g.Missing) > 0 {
		parts := make([]string, 0, len(g.Missing))
		for _, item := range g.Missing {
			desc := "missing " + item.Role + " " + item.ID
			if item.GUID != "" {
				desc += " (GUID " + item.GUID + ")"
			}
			parts = append(parts, desc)
		}
		return "generation " + g.GenerationID + " has lost its storage: " + strings.Join(parts, ", ")
	}
	if g.Reason != "" {
		return g.GenerationID + ": " + g.Reason
	}
	return g.GenerationID + ": generation storage is not live"
}

type baseSummary struct {
	SourceKind       string                   `json:"source_kind" yaml:"source_kind"`
	GenerationID     string                   `json:"generation_id" yaml:"generation_id"`
	State            string                   `json:"state" yaml:"state"`
	Generations      []baseGenerationLiveness `json:"generations,omitempty" yaml:"generations,omitempty"`
	GenerationsError string                   `json:"generations_error,omitempty" yaml:"generations_error,omitempty"`
}

func newMachineBase(options *globalOptions, daemon daemonPaths) *cobra.Command {
	command := &cobra.Command{Use: "base", Short: "Inspect base freshness and select retained imported generations", Args: cobra.NoArgs}
	baseArgs := func() map[string]any {
		args := map[string]any{}
		if options.configPath != "" {
			args["config_path"] = options.configPath
		}
		return args
	}
	var check bool
	status := &cobra.Command{Use: "status", Short: "Read cached base evidence without starting a guest", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		args := baseArgs()
		if check {
			args["check_remotes"] = true
		}
		result, err := submitSimpleOperation[map[string]any](cmd, daemon, capability.MachineBaseStatusV1, args)
		if err != nil {
			return printRefusal(cmd, options.format, err)
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, result)
		}
		summary, err := decodeBaseSummary(result)
		if err != nil {
			return err
		}
		if _, err := fmt.Fprintf(cmd.OutOrStdout(), "%s base %s: %s\n", summary.SourceKind, summary.GenerationID, summary.State); err != nil {
			return err
		}
		return writeGenerationLiveness(cmd.OutOrStdout(), summary)
	}}
	status.Flags().BoolVar(&check, "check-remotes", false, "Explicitly compare bounded GitLab observations with this generation's manifest")
	history := &cobra.Command{Use: "history", Short: "List all admitted imported generations and retained refresh evidence", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		payload, err := submitSimpleOperation[struct {
			History []map[string]any `json:"history"`
		}](cmd, daemon, capability.MachineBaseHistoryV1, baseArgs())
		if err != nil {
			return printRefusal(cmd, options.format, err)
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, payload.History)
		}
		for i, raw := range payload.History {
			item, err := decodeBaseSummary(raw)
			if err != nil {
				return err
			}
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
		req := baseArgs()
		req["generation_id"] = args[0]
		result, err := submitSimpleOperation[map[string]any](cmd, daemon, capability.MachineBaseSelectV1, req)
		if err != nil {
			return printRefusal(cmd, options.format, err)
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, result)
		}
		summary, err := decodeBaseSummary(result)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "Selected imported base %s for future clones.\n", summary.GenerationID)
		return err
	}}
	command.AddCommand(status, history, rollback)
	return command
}

func decodeBaseSummary(raw map[string]any) (baseSummary, error) {
	data, err := json.Marshal(raw)
	if err != nil {
		return baseSummary{}, err
	}
	var s baseSummary
	if err := json.Unmarshal(data, &s); err != nil {
		return baseSummary{}, err
	}
	return s, nil
}

func writeGenerationLiveness(w io.Writer, result baseSummary) error {
	if result.GenerationsError != "" {
		_, err := fmt.Fprintf(w, "generation storage: not checked (%s)\n", result.GenerationsError)
		return err
	}
	for _, g := range result.Generations {
		line := "generation " + g.GenerationID + ": live"
		if problem := g.problem(); problem != "" {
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
