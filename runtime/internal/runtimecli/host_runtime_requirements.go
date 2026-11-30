package runtimecli

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/assets"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/version"
	"github.com/fairly-certain/somewhere/runtime/internal/hostprereq"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/spf13/cobra"
)

func newRuntimePrerequisites(options *globalOptions) *cobra.Command {
	var apply, check bool
	cmd := &cobra.Command{Use: "prerequisites", Short: "Review missing Ubuntu 24.04 host packages; apply only an explicitly checked new-package transaction", Args: cobra.NoArgs, Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, _ []string) error {
		if options.format != output.Table {
			return fmt.Errorf("package preparation streams its review and progress; use --output table")
		}
		return hostprereq.Run(cmd.Context(), runner.ExecRunner{}, apply, check, cmd.InOrStdin(), cmd.OutOrStdout(), cmd.ErrOrStderr())
	}}
	cmd.Flags().BoolVar(&apply, "apply", false, "Install reviewed missing packages; refuse upgrades, removals and protected package changes")
	cmd.Flags().BoolVar(&check, "check", false, "Check installed prerequisites without APT resolution or installation")
	cmd.MarkFlagsMutuallyExclusive("apply", "check")
	return cmd
}
func newRuntimeReleaseInfo(options *globalOptions) *cobra.Command {
	return &cobra.Command{Use: "release-info", Short: "Read this binary's runtime contract and embedded installer identities without host access", Args: cobra.NoArgs, Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, _ []string) error {
		digest := func(data []byte) string { sum := sha256.Sum256(data); return hex.EncodeToString(sum[:]) }
		result := struct {
			Version             version.Info    `json:"version" yaml:"version"`
			Runtime             machined.Status `json:"runtime" yaml:"runtime"`
			InstallerSHA256     string          `json:"installer_sha256" yaml:"installer_sha256"`
			PrerequisitesSHA256 string          `json:"prerequisites_sha256" yaml:"prerequisites_sha256"`
		}{version.Current(), machined.ReleaseStatus(), digest(assets.HostRuntimeInstaller), digest(assets.HostPrerequisites)}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, result)
		}
		_, err := fmt.Fprintf(cmd.OutOrStdout(), "Packaged runtime protocol %d, registry schema %d. Installer SHA-256 %s. Prerequisites SHA-256 %s. This reports source capabilities, not installed or native qualification.\n", result.Runtime.Protocol, result.Runtime.RegistrySchema, result.InstallerSHA256, result.PrerequisitesSHA256)
		return err
	}}
}
