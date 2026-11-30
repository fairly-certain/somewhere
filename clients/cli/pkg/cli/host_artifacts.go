package cli

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
)

const (
	artifactCachePort       = 9419
	artifactDefaultParallel = 4
	artifactCacheUnit       = "sw-artifact-cache.service"
)

type artifactEntry struct {
	Name   string `json:"name" yaml:"name"`
	Arch   string `json:"arch" yaml:"arch"`
	SHA256 string `json:"sha256" yaml:"sha256"`
	URL    string `json:"url" yaml:"url"`
	State  string `json:"state" yaml:"state"`
	Bytes  int64  `json:"bytes" yaml:"bytes"`
	Error  string `json:"error,omitempty" yaml:"error,omitempty"`
}

type artifactStatus struct {
	Root      string          `json:"root" yaml:"root"`
	Bytes     int64           `json:"bytes" yaml:"bytes"`
	Artifacts []artifactEntry `json:"artifacts" yaml:"artifacts"`
	Unpinned  []string        `json:"unpinned,omitempty" yaml:"unpinned,omitempty"`
}

type artifactFetchResult struct {
	Root       string          `json:"root" yaml:"root"`
	Seconds    float64         `json:"seconds" yaml:"seconds"`
	Downloaded int64           `json:"downloaded_bytes" yaml:"downloaded_bytes"`
	Stored     int64           `json:"stored_bytes" yaml:"stored_bytes"`
	Artifacts  []artifactEntry `json:"artifacts" yaml:"artifacts"`
	Refused    []string        `json:"refused,omitempty" yaml:"refused,omitempty"`
	Failed     []string        `json:"failed,omitempty" yaml:"failed,omitempty"`
}

func newHostArtifacts(options *globalOptions, daemon daemonPaths) *cobra.Command {
	command := &cobra.Command{Use: "artifacts", Short: "Keep the pinned guest downloads on the host and serve them to guests", Args: cobra.NoArgs,
		Long: "Every file toolchains.json pins by SHA-256 (JDKs, Node releases, Maven, SDKMAN, agent tools) is stored under " +
			"~/.local/share/somewhere/artifacts/sha256/<digest> once its bytes match the pin. Guests read them from " +
			"http://host.sw.internal:" + strconv.Itoa(artifactCachePort) + "/sha256/<digest> and fall back to the pinned URL. " +
			"See docs/machines/artifact-cache.md."}
	command.AddCommand(newHostArtifactsFetch(options, daemon), newHostArtifactsStatus(options, daemon), newHostArtifactsServe(options, daemon))
	return command
}

func megabytes(bytes int64) string { return fmt.Sprintf("%.1f MB", float64(bytes)/1e6) }

func newHostArtifactsFetch(options *globalOptions, daemon daemonPaths) *cobra.Command {
	parallel, all := artifactDefaultParallel, false
	command := &cobra.Command{Use: "fetch", Short: "Download every pinned file the store lacks and verify it before storing", Args: cobra.NoArgs,
		Long: "Hashes every stored pin and downloads the absent or corrupt ones from their pinned URLs through swd. A download whose SHA-256 " +
			"differs from its pin is refused and named; nothing is stored for it. The command fails when any pin was refused or failed. " +
			"Without --all-architectures only this host's architecture and the architecture-independent files are fetched.",
		RunE: func(cmd *cobra.Command, _ []string) error {
			result, err := submitSimpleOperation[artifactFetchResult](cmd, daemon, capability.ArtifactsFetchV1, map[string]any{
				"parallel":          parallel,
				"all_architectures": all,
			})
			if err != nil {
				return err
			}
			if structured(options.format) {
				if err := output.Encode(cmd.OutOrStdout(), options.format, result); err != nil {
					return err
				}
			} else {
				fetched := 0
				for _, entry := range result.Artifacts {
					if entry.State == "fetched" {
						fetched++
					}
				}
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%d pins in %.0f s: %d fetched (%s), %d already present, %d refused, %d failed; %s stored.\n",
					len(result.Artifacts), result.Seconds, fetched, megabytes(result.Downloaded), len(result.Artifacts)-fetched-len(result.Refused)-len(result.Failed),
					len(result.Refused), len(result.Failed), megabytes(result.Stored))
				for _, entry := range result.Artifacts {
					if entry.Error != "" {
						_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  %s %s (%s): %s\n", entry.State, entry.Name, entry.Arch, entry.Error)
					}
				}
			}
			if len(result.Refused) > 0 {
				return clierror.New("SW_ARTIFACT_REFUSED", fmt.Sprintf("%d pinned downloads did not match their digest: %s", len(result.Refused), strings.Join(result.Refused, ", "))).
					WithHint("The URL served other bytes than toolchains.json pins; check the pin before changing it")
			}
			if len(result.Failed) > 0 {
				return clierror.New("SW_ARTIFACT_FETCH_FAILED", fmt.Sprintf("%d pinned downloads failed: %s", len(result.Failed), strings.Join(result.Failed, ", "))).
					WithHint("Run sw host artifacts fetch again; what was stored stays")
			}
			return nil
		}}
	command.Flags().IntVar(&parallel, "parallel", artifactDefaultParallel, "Files downloaded at once")
	command.Flags().BoolVar(&all, "all-architectures", false, "Fetch the amd64 and arm64 files of every pin")
	return command
}

func newHostArtifactsStatus(options *globalOptions, daemon daemonPaths) *cobra.Command {
	verify, all := false, false
	command := &cobra.Command{Use: "status", Short: "Read which pinned files the store holds, without the network", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			status, err := submitSimpleOperation[artifactStatus](cmd, daemon, capability.ArtifactsStatusV1, map[string]any{
				"verify":            verify,
				"all_architectures": all,
			})
			if err != nil {
				return err
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, status)
			}
			present := 0
			for _, entry := range status.Artifacts {
				if entry.State == "present" {
					present++
				}
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%-8s %10s  %-32s %-6s %.12s\n", entry.State, megabytes(entry.Bytes), entry.Name, entry.Arch, entry.SHA256)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "%d of %d pins present, %s; %d stored files no pin names.\n", present, len(status.Artifacts), megabytes(status.Bytes), len(status.Unpinned))
			return err
		}}
	command.Flags().BoolVar(&verify, "verify", false, "Hash every stored file against its digest")
	command.Flags().BoolVar(&all, "all-architectures", false, "List the amd64 and arm64 files of every pin")
	return command
}

type artifactServeResult struct {
	Unit    string `json:"unit" yaml:"unit"`
	Path    string `json:"path" yaml:"path"`
	Listen  string `json:"listen,omitempty" yaml:"listen,omitempty"`
	Network string `json:"network,omitempty" yaml:"network,omitempty"`
	Active  string `json:"active" yaml:"active"`
	Removed bool   `json:"removed,omitempty" yaml:"removed,omitempty"`
}

func newHostArtifactsServe(options *globalOptions, daemon daemonPaths) *cobra.Command {
	remove := false
	command := &cobra.Command{Use: "serve", Short: "Serve the store read-only to guests on the Somewhere bridge as a systemd user unit", Args: cobra.NoArgs,
		Long: "Writes and starts " + artifactCacheUnit + " through swd: GET /sha256/<digest> only, listening on " +
			"firecracker.host_address port " + strconv.Itoa(artifactCachePort) + " alone, admitting only clients on that address's /24. " +
			"--remove stops and removes the unit; the store stays.",
		RunE: func(cmd *cobra.Command, _ []string) error {
			args := map[string]any{"remove": remove}
			if !remove && options.config.Firecracker.HostAddress != "" {
				args["address"] = options.config.Firecracker.HostAddress
			}
			result, err := submitSimpleOperation[artifactServeResult](cmd, daemon, capability.ArtifactsServeV1, args)
			if err != nil {
				return err
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, result)
			}
			if result.Removed {
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "Removed %s; the store stays on disk.\n", artifactCacheUnit)
			} else {
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "%s is %s: http://%s/sha256/<digest> for %s.\n", artifactCacheUnit, result.Active, result.Listen, result.Network)
			}
			return err
		}}
	command.Flags().BoolVar(&remove, "remove", false, "Stop and remove the unit")
	return command
}
