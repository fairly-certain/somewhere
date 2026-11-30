package runtimecli

import (
	"path/filepath"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/runtime/internal/baseinputs"
	"github.com/fairly-certain/somewhere/runtime/internal/basework"
	"github.com/spf13/cobra"
)

func newRuntimeReviewBuildWork(options *globalOptions) *cobra.Command {
	var approved, inputs string
	command := &cobra.Command{Use: "review-base-build PLAN", Short: "Review the exact public files for a base build without contacting a guest", Args: cobra.ExactArgs(1), Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, args []string) error {
		plan, err := filepath.Abs(args[0])
		if err != nil {
			return err
		}
		source, err := filepath.Abs(inputs)
		if err != nil {
			return err
		}
		approval, err := baseinputs.PrepareBuildWork(cmd.Context(), source, plan, approved)
		if err != nil {
			return err
		}
		prepared, err := baseinputs.LoadBuild(cmd.Context(), plan, approved)
		if err != nil {
			return err
		}
		review, err := baseinputs.InspectBuildWork(approval, prepared.Plan.Spec.CompanionSHA256)
		if err != nil {
			return err
		}
		format := options.format
		if !structured(format) {
			format = output.JSON
		}
		return output.Encode(cmd.OutOrStdout(), format, struct {
			Inputs basework.Inputs `json:"inputs" yaml:"inputs"`
			Review basework.Review `json:"review" yaml:"review"`
		}{approval, review})
	}}
	command.Flags().StringVar(&inputs, "inputs", "", "Captured application inputs directory")
	command.Flags().StringVar(&approved, "sha256", "", "Approved build-plan SHA-256")
	for _, name := range []string{"inputs", "sha256"} {
		_ = command.MarkFlagRequired(name)
	}
	return command
}
