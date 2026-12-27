package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/updater"
	"github.com/spf13/cobra"
)

func newInternalWriteSuiteCatalog() *cobra.Command {
	var opts updater.WriteSuiteCatalogOptions
	var componentsJSONPath string
	var seatMin, seatMax int
	cmd := &cobra.Command{
		Use:         "write-suite-catalog",
		Hidden:      true,
		Args:        cobra.NoArgs,
		Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			if componentsJSONPath != "" {
				raw, err := updater.ReadRegularNoFollowBounded(componentsJSONPath, updater.MaxManifestBytes)
				if err != nil {
					return clierror.New("SW_UPDATE_SUITE_CATALOG_INVALID", fmt.Sprintf("cannot read components JSON %s", componentsJSONPath)).WithCause(err)
				}
				var comps map[string]updater.SuiteComponentRelease
				if err := json.Unmarshal(raw, &comps); err != nil {
					return clierror.New("SW_UPDATE_SUITE_CATALOG_INVALID", fmt.Sprintf("cannot parse components JSON %s", componentsJSONPath)).WithCause(err)
				}
				opts.Components = comps
			}
			opts.SeatWireProtocol = updater.VersionRange{Min: seatMin, Max: seatMax}
			_, digest, err := updater.WriteSuiteCatalog(opts)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), digest)
			return err
		},
	}
	cmd.Flags().StringVar(&opts.Channel, "channel", "", "Suite channel: canary, beta, or stable")
	cmd.Flags().StringVar(&opts.Version, "version", "", "Canonical suite release tag matching --channel")
	cmd.Flags().StringVar(&opts.PublishedAt, "published-at", "", "RFC 3339 UTC publication timestamp (defaults to current UTC time)")
	cmd.Flags().StringVar(&opts.SomewhereManifest, "manifest", "", "Path to somewhere release-manifest.json")
	cmd.Flags().StringVar(&opts.Repo, "repo", "fairly-certain/somewhere", "GitHub owner/repo for the somewhere component")
	cmd.Flags().StringVar(&opts.ManifestURL, "manifest-url", "", "Override manifest_url for the somewhere component")
	cmd.Flags().StringVar(&opts.SignatureURL, "signature-url", "", "Override signature_url for the somewhere component")
	cmd.Flags().StringVar(&componentsJSONPath, "components-json", "", "Optional JSON file mapping component IDs to SuiteComponentRelease entries")
	cmd.Flags().IntVar(&seatMin, "seat-protocol-min", 2, "Minimum supported seat wire protocol version")
	cmd.Flags().IntVar(&seatMax, "seat-protocol-max", 2, "Maximum supported seat wire protocol version")
	cmd.Flags().StringVar(&opts.Out, "out", "", "Output suite-channel-<channel>.json path")
	return cmd
}

func newInternalVerifySuiteCatalog() *cobra.Command {
	var catalogPath, sigPath, signersPath string
	cmd := &cobra.Command{
		Use:         "verify-suite-catalog",
		Hidden:      true,
		Args:        cobra.NoArgs,
		Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			if catalogPath == "" || sigPath == "" {
				return clierror.New("SW_UPDATE_SUITE_CATALOG_INVALID", "verify-suite-catalog requires --catalog and --sig")
			}
			catalogRaw, err := updater.ReadRegularNoFollowBounded(catalogPath, updater.MaxManifestBytes)
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					return clierror.New("SW_UPDATE_SUITE_CATALOG_MISSING", fmt.Sprintf("missing suite catalog %s", catalogPath)).WithCause(err)
				}
				return clierror.New("SW_UPDATE_SUITE_CATALOG_INVALID", fmt.Sprintf("cannot read suite catalog %s", catalogPath)).WithCause(err)
			}
			sigRaw, err := updater.ReadRegularNoFollowBounded(sigPath, updater.MaxManifestBytes)
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					return clierror.New("SW_UPDATE_SIGNATURE_MISSING", fmt.Sprintf("missing suite catalog signature %s", sigPath)).WithCause(err)
				}
				return clierror.New("SW_UPDATE_SIGNATURE_INVALID", fmt.Sprintf("cannot read suite catalog signature %s", sigPath)).WithCause(err)
			}
			home, _ := os.UserHomeDir()
			verified, err := updater.VerifySuiteCatalog(catalogRaw, sigRaw, updater.VerifyManifestOptions{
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
	cmd.Flags().StringVar(&catalogPath, "catalog", "", "Path to suite-channel-<channel>.json")
	cmd.Flags().StringVar(&sigPath, "sig", "", "Path to suite-channel-<channel>.json.sig")
	cmd.Flags().StringVar(&signersPath, "signers", "", "Optional OpenSSH allowed_signers path")
	return cmd
}

func newInternalPromoteSuiteCatalog() *cobra.Command {
	var opts updater.PromoteSuiteCatalogOptions
	cmd := &cobra.Command{
		Use:         "promote-suite-catalog",
		Short:       "Promote a verified suite catalog to beta or stable without rebuilding components",
		Hidden:      true,
		Args:        cobra.NoArgs,
		Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, digest, err := updater.PromoteSuiteCatalog(opts)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), digest)
			return err
		},
	}
	cmd.Flags().StringVar(&opts.In, "in", "", "Source suite-channel-<source>.json")
	cmd.Flags().StringVar(&opts.Channel, "channel", "", "Channel to promote to: beta or stable")
	cmd.Flags().StringVar(&opts.Version, "version", "", "Version of the promoted suite release")
	cmd.Flags().StringVar(&opts.PublishedAt, "published-at", "", "RFC 3339 UTC publication timestamp (defaults to current UTC time)")
	cmd.Flags().StringVar(&opts.SourceSomewhereManifest, "source-manifest", "", "Optional source somewhere release-manifest.json to bind against")
	cmd.Flags().StringVar(&opts.PromotedSomewhereManifest, "somewhere-manifest", "", "Optional promoted somewhere release-manifest.json used to update components.somewhere")
	cmd.Flags().StringVar(&opts.SomewhereRepo, "repo", "", "Optional GitHub owner/repo override for components.somewhere (requires --somewhere-manifest)")
	cmd.Flags().StringVar(&opts.SomewhereManifestURL, "somewhere-manifest-url", "", "Optional manifest_url override for components.somewhere (requires --somewhere-manifest)")
	cmd.Flags().StringVar(&opts.SomewhereSignatureURL, "somewhere-sig-url", "", "Optional signature_url override for components.somewhere (requires --somewhere-manifest)")
	cmd.Flags().StringVar(&opts.Out, "out", "", "Output suite-channel-<target>.json path")
	return cmd
}
