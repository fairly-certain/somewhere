package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/updater"
	"github.com/spf13/cobra"
)

// newInternalCommand holds only the local release-verification and host-role
// helpers invoked by forge update and host installation. All Firecracker
// runtime internal commands moved to cli/cmd/sw-machined (Phase P5).
func newInternalCommand() *cobra.Command {
	command := &cobra.Command{
		Use:         "internal",
		Hidden:      true,
		Args:        cobra.NoArgs,
		Annotations: map[string]string{skipConfigAnnotation: "true"},
	}
	platform := ""
	verify := &cobra.Command{
		Use:         "verify-release-binary <path>",
		Hidden:      true,
		Args:        cobra.ExactArgs(1),
		Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(_ *cobra.Command, args []string) error {
			if platform == "" {
				return clierror.New("SW_UPDATE_PLATFORM_REQUIRED", "release binary verification requires --platform")
			}
			return updater.VerifyReleaseBinary(args[0], platform)
		},
	}
	verify.Flags().StringVar(&platform, "platform", "", "Expected release platform")
	command.AddCommand(verify)
	command.AddCommand(newInternalHostRole())
	guestPlatform := ""
	guest := &cobra.Command{
		Use:         "verify-release-guest-agent <path>",
		Hidden:      true,
		Args:        cobra.ExactArgs(1),
		Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(_ *cobra.Command, args []string) error {
			return updater.VerifyReleaseGuestAgent(args[0], guestPlatform)
		},
	}
	guest.Flags().StringVar(&guestPlatform, "platform", "", "Expected Linux guest control platform")
	command.AddCommand(guest)
	command.AddCommand(newInternalWriteReleaseManifest())
	command.AddCommand(newInternalVerifyReleaseManifest())
	command.AddCommand(newInternalPromoteReleaseManifest())
	command.AddCommand(newInternalWriteSuiteCatalog())
	command.AddCommand(newInternalVerifySuiteCatalog())
	command.AddCommand(newInternalPromoteSuiteCatalog())
	return command
}

func newInternalWriteReleaseManifest() *cobra.Command {
	var opts updater.WriteManifestOptions
	cmd := &cobra.Command{
		Use:         "write-release-manifest",
		Hidden:      true,
		Args:        cobra.NoArgs,
		Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, digest, err := updater.WriteReleaseManifest(opts)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), digest)
			return err
		},
	}
	cmd.Flags().StringVar(&opts.Dir, "dir", "", "Directory holding release binaries or archives")
	cmd.Flags().StringVar(&opts.Layout, "layout", "", "Input layout: dist or release-assets")
	cmd.Flags().StringVar(&opts.Version, "version", "", "Release version")
	cmd.Flags().StringVar(&opts.Channel, "channel", "", "Release channel: local, canary, beta, or stable")
	cmd.Flags().StringVar(&opts.Commit, "commit", "", "Git commit SHA")
	cmd.Flags().BoolVar(&opts.Dirty, "dirty", false, "Mark the release manifest as built from a dirty working tree")
	cmd.Flags().StringVar(&opts.BuildDate, "build-date", "", "RFC 3339 build timestamp")
	cmd.Flags().StringVar(&opts.Out, "out", "", "Output release-manifest.json path")
	cmd.Flags().StringVar(&opts.MacApp, "mac-app", "", "Optional macOS app archive zip path")
	cmd.Flags().StringVar(&opts.MacAppcast, "mac-appcast", "", "Optional macOS Sparkle appcast.xml path")
	return cmd
}

func newInternalVerifyReleaseManifest() *cobra.Command {
	var manifestPath, sigPath, signersPath string
	cmd := &cobra.Command{
		Use:         "verify-release-manifest",
		Hidden:      true,
		Args:        cobra.NoArgs,
		Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			if manifestPath == "" || sigPath == "" {
				return clierror.New("SW_UPDATE_MANIFEST_INVALID", "verify-release-manifest requires --manifest and --sig")
			}
			manifestRaw, err := os.ReadFile(filepath.Clean(manifestPath)) // #nosec G304 -- CLI flag path.
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					return clierror.New("SW_UPDATE_MANIFEST_MISSING", fmt.Sprintf("missing release manifest %s", manifestPath)).WithCause(err)
				}
				return clierror.New("SW_UPDATE_MANIFEST_INVALID", fmt.Sprintf("cannot read release manifest %s", manifestPath)).WithCause(err)
			}
			sigRaw, err := os.ReadFile(filepath.Clean(sigPath)) // #nosec G304 -- CLI flag path.
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					return clierror.New("SW_UPDATE_SIGNATURE_MISSING", fmt.Sprintf("missing release signature %s", sigPath)).WithCause(err)
				}
				return clierror.New("SW_UPDATE_SIGNATURE_INVALID", fmt.Sprintf("cannot read release signature %s", sigPath)).WithCause(err)
			}
			home, _ := os.UserHomeDir()
			verified, err := updater.VerifySignedManifest(manifestRaw, sigRaw, updater.VerifyManifestOptions{
				HomeDir:     home,
				SignersPath: signersPath,
			})
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "%s %s\n", verified.SignerPrincipal, verified.Digest)
			return err
		},
	}
	cmd.Flags().StringVar(&manifestPath, "manifest", "", "Path to release-manifest.json")
	cmd.Flags().StringVar(&sigPath, "sig", "", "Path to release-manifest.sig")
	cmd.Flags().StringVar(&signersPath, "signers", "", "Optional OpenSSH allowed_signers path")
	return cmd
}

func newInternalPromoteReleaseManifest() *cobra.Command {
	var opts updater.PromoteOptions
	cmd := &cobra.Command{
		Use:         "promote-release-manifest",
		Short:       "Promote a verified release to beta or stable without rebuilding it",
		Hidden:      true,
		Args:        cobra.NoArgs,
		Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, digest, err := updater.PromoteManifest(opts)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), digest)
			return err
		},
	}
	cmd.Flags().StringVar(&opts.In, "in", "", "Source release-manifest.json")
	cmd.Flags().StringVar(&opts.Dir, "dir", "", "Directory holding the published component archives")
	cmd.Flags().StringVar(&opts.Version, "version", "", "Version of the promoted release")
	cmd.Flags().StringVar(&opts.Channel, "channel", "", "Channel to promote to: beta or stable")
	cmd.Flags().StringVar(&opts.Out, "out", "", "Output release-manifest.json path")
	return cmd
}
