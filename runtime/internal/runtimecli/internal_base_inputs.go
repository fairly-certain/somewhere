package runtimecli

import (
	"path/filepath"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/runtime/internal/baseinputs"
	"github.com/spf13/cobra"
)

func newInternalProvisionBaseData() *cobra.Command {
	var plan, approved, boot string
	command := &cobra.Command{Use: "provision-base-data INPUTS", Hidden: true, Args: cobra.ExactArgs(1), Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, args []string) error {
		return baseinputs.ProvisionData(cmd.Context(), args[0], plan, approved, boot, cmd.InOrStdin(), cmd.OutOrStdout())
	}}
	command.Flags().StringVar(&plan, "plan", "", "Private approved data plan")
	command.Flags().StringVar(&approved, "sha256", "", "Approved data-plan SHA-256")
	command.Flags().StringVar(&boot, "expected-boot-id", "", "Bound current guest boot")
	for _, name := range []string{"plan", "sha256", "expected-boot-id"} {
		_ = command.MarkFlagRequired(name)
	}
	return command
}

func newInternalProvisionBaseBuild() *cobra.Command {
	var plan, approved string
	command := &cobra.Command{Use: "provision-base-build INPUTS", Hidden: true, Args: cobra.ExactArgs(1), Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, args []string) error {
		item, err := baseinputs.ProvisionBuild(cmd.Context(), args[0], plan, approved, cmd.ErrOrStderr())
		if err != nil {
			return err
		}
		return output.Encode(cmd.OutOrStdout(), output.JSON, item)
	}}
	command.Flags().StringVar(&plan, "plan", "", "Private frozen build-plan directory")
	command.Flags().StringVar(&approved, "sha256", "", "Approved build-plan SHA-256")
	_ = command.MarkFlagRequired("plan")
	_ = command.MarkFlagRequired("sha256")
	return command
}

func newInternalMaterializeBaseInputs(inspect bool) *cobra.Command {
	var approved, target string
	use := "materialize-base-inputs DIRECTORY"
	if inspect {
		use = "verify-materialized-base-inputs DIRECTORY"
	}
	command := &cobra.Command{
		Use: use, Hidden: true, Args: cobra.ExactArgs(1),
		Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, args []string) error {
			directory, err := filepath.Abs(args[0])
			if err != nil {
				return err
			}
			destination, err := filepath.Abs(target)
			if err != nil {
				return err
			}
			operation := baseinputs.Materialize
			if inspect {
				operation = baseinputs.VerifyMaterialized
			}
			item, err := operation(cmd.Context(), directory, approved, destination)
			if err != nil {
				return err
			}
			return output.Encode(cmd.OutOrStdout(), output.JSON, item)
		},
	}
	command.Flags().StringVar(&approved, "sha256", "", "Approved input manifest SHA-256")
	command.Flags().StringVar(&target, "target", "", "Application stack directory")
	_ = command.MarkFlagRequired("sha256")
	_ = command.MarkFlagRequired("target")
	return command
}
