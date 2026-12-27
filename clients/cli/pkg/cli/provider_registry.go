package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/updater"
)

const (
	bundlePreviousDir      = ".previous"
	bundleClassFile        = "class.json"
	bundleConformanceSig   = "conformance.sig"
	conformanceNamespace   = "sw-conformance"
	ociAcceptIndexManifest = "application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json"
	ociAcceptManifest      = "application/vnd.oci.image.manifest.v1+json"
	maxRegistryPayload     = 64 << 20
)

var (
	// bundleRegistryHTTPClient is overridden in tests for httptest.NewTLSServer.
	bundleRegistryHTTPClient = &http.Client{Timeout: 30 * time.Second}
	bundlesLockMu            sync.Mutex
)

type bundleSearchHit struct {
	Bundle    string `json:"bundle" yaml:"bundle"`
	Version   string `json:"version" yaml:"version"`
	Registry  string `json:"registry" yaml:"registry"`
	Kind      string `json:"kind" yaml:"kind"`
	Platform  string `json:"platform" yaml:"platform"`
	Reference string `json:"reference,omitempty" yaml:"reference,omitempty"`
}

type bundleOutdatedEntry struct {
	Bundle           string `json:"bundle" yaml:"bundle"`
	InstalledVersion string `json:"installed_version" yaml:"installed_version"`
	AvailableVersion string `json:"available_version,omitempty" yaml:"available_version,omitempty"`
	Registry         string `json:"registry,omitempty" yaml:"registry,omitempty"`
	Reference        string `json:"reference,omitempty" yaml:"reference,omitempty"`
	Outdated         bool   `json:"outdated" yaml:"outdated"`
	Status           string `json:"status" yaml:"status"`
}

type moduleUpgradeResult struct {
	Bundle            string         `json:"bundle" yaml:"bundle"`
	Action            string         `json:"action" yaml:"action"`
	FromGeneration    *string        `json:"from_generation,omitempty" yaml:"from_generation,omitempty"`
	ToGeneration      string         `json:"to_generation" yaml:"to_generation"`
	Version           string         `json:"version" yaml:"version"`
	Trust             string         `json:"trust" yaml:"trust"`
	Class             string         `json:"class" yaml:"class"`
	AutoPromoted      bool           `json:"auto_promoted" yaml:"auto_promoted"`
	PreviousPreserved bool           `json:"previous_preserved" yaml:"previous_preserved"`
	RolledBack        bool           `json:"rolled_back" yaml:"rolled_back"`
	Evidence          map[string]any `json:"evidence,omitempty" yaml:"evidence,omitempty"`
}

type bundleLockReport struct {
	Path    string             `json:"path" yaml:"path"`
	Bundles int                `json:"bundles" yaml:"bundles"`
	Lock    config.BundlesLock `json:"lock" yaml:"lock"`
}

type fetchedBundleArtifact struct {
	ManifestJSON      []byte
	SchemasJSON       []byte
	ExecutableName    string
	ExecutableBytes   []byte
	ExecutableSHA256  string
	BundleSig         []byte
	ConformanceJSON   []byte
	ConformanceSig    []byte
	Signer            string
	Version           string
	ResolvedReference string
}

type bundleInstallRecord struct {
	Executable       string `json:"executable"`
	ExecutableSHA256 string `json:"executable_sha256"`
	Trust            string `json:"trust"`
	Signer           string `json:"signer,omitempty"`
	Conformance      string `json:"conformance,omitempty"`
}

type bundleClassRecord struct {
	Class      string   `json:"class"`
	Generation string   `json:"generation"`
	Chain      []string `json:"chain"`
	Report     string   `json:"report,omitempty"`
	Operation  string   `json:"operation,omitempty"`
}

type ociManifestPayload struct {
	Manifests []ociIndexEntry `json:"manifests"`
	Layers    []ociLayer      `json:"layers"`
}

type ociIndexEntry struct {
	Digest   string       `json:"digest"`
	Platform *ociPlatform `json:"platform"`
}

type ociPlatform struct {
	OS           string `json:"os"`
	Architecture string `json:"architecture"`
}

type ociLayer struct {
	Digest      string            `json:"digest"`
	Annotations map[string]string `json:"annotations"`
}

type mirrorIndex struct {
	Bundles []mirrorBundleEntry `json:"bundles"`
}

type mirrorBundleEntry struct {
	Bundle         string         `json:"bundle"`
	Version        string         `json:"version"`
	Platform       string         `json:"platform"`
	ExecutableName string         `json:"executable_name"`
	Manifest       mirrorBlobRef  `json:"manifest"`
	Schemas        mirrorBlobRef  `json:"schemas"`
	Executable     mirrorBlobRef  `json:"executable"`
	BundleSig      *mirrorBlobRef `json:"bundle_sig,omitempty"`
	Conformance    *mirrorBlobRef `json:"conformance,omitempty"`
	ConformanceSig *mirrorBlobRef `json:"conformance_sig,omitempty"`
}

type mirrorBlobRef struct {
	URL    string `json:"url"`
	Digest string `json:"digest"`
}

type progetBundleEnvelope struct {
	ManifestJSON     string `json:"manifest_json"`
	SchemasJSON      string `json:"schemas_json"`
	ExecutableName   string `json:"executable_name"`
	ExecutableBase64 string `json:"executable_base64"`
	ExecutableSHA256 string `json:"executable_sha256"`
	BundleSig        string `json:"bundle_sig,omitempty"`
	ConformanceJSON  string `json:"conformance_json,omitempty"`
	ConformanceSig   string `json:"conformance_sig,omitempty"`
}

func newProviderSearchCommand(options *globalOptions) *cobra.Command {
	var registryName string
	command := &cobra.Command{
		Use:   "search [query]",
		Short: "Search configured bundle registries without external CLIs",
		Args:  cobra.MaximumNArgs(1),
		Long:  "Queries bundle_registries configured in ~/.config/somewhere/config.toml (OCI Distribution v2 catalogs, HTTPS mirror index.json, ProGet, or file:// directories) without invoking gh or docker.",
		RunE: func(cmd *cobra.Command, args []string) error {
			query := ""
			if len(args) == 1 {
				query = strings.TrimSpace(args[0])
			}
			hits, err := providerSearch(cmd.Context(), options.config, registryName, query)
			if err != nil {
				return err
			}
			if structured(options.format) {
				return encodeOutput(cmd.OutOrStdout(), options.format, hits)
			}
			if len(hits) == 0 {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "No matching bundles found.")
				return nil
			}
			w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
			_, _ = fmt.Fprintln(w, "BUNDLE\tVERSION\tREGISTRY\tKIND\tPLATFORM\tREFERENCE")
			for _, h := range hits {
				_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", h.Bundle, h.Version, h.Registry, h.Kind, h.Platform, h.Reference)
			}
			return w.Flush()
		},
	}
	command.Flags().StringVar(&registryName, "registry", "", "Limit search to one named registry from bundle_registries")
	return command
}

func newProviderOutdatedCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	return &cobra.Command{
		Use:   "outdated",
		Short: "Compare installed bundles and bundles.lock against configured registries",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			entries, err := providerOutdated(cmd.Context(), options, daemon)
			if err != nil {
				return err
			}
			if structured(options.format) {
				return encodeOutput(cmd.OutOrStdout(), options.format, entries)
			}
			if len(entries) == 0 {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "No installed or configured bundles to check.")
				return nil
			}
			w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
			_, _ = fmt.Fprintln(w, "BUNDLE\tINSTALLED\tAVAILABLE\tREGISTRY\tSTATUS")
			for _, e := range entries {
				avail := e.AvailableVersion
				if avail == "" {
					avail = "-"
				}
				reg := e.Registry
				if reg == "" {
					reg = "-"
				}
				_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", e.Bundle, e.InstalledVersion, avail, reg, e.Status)
			}
			return w.Flush()
		},
	}
}

func newProviderUpdateCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var registryName, reference, version string
	var promote, offline, yes bool
	command := &cobra.Command{
		Use:   "update [bundle]",
		Short: "Fetch, verify, and upgrade an installed or configured bundle",
		Args:  cobra.MaximumNArgs(1),
		Long:  "Fetches bundle artifacts from configured registries, verifies SHA-256 digests and OpenSSH bundle.sig against bundle-signers, and upgrades via swd (kernel.module.upgrade.v1) when reachable or stages atomically offline preserving .previous/, then updates bundles.lock.",
		RunE: func(cmd *cobra.Command, args []string) error {
			bundleID := ""
			if len(args) == 1 {
				bundleID = strings.TrimSpace(args[0])
			}
			if bundleID == "" && (reference != "" || version != "") {
				return clierror.New("SW_PROVIDER_UPDATE_FLAGS", "--ref and --version require a bundle name")
			}
			if !yes {
				if tty, ok := openTerminal(); ok {
					defer func() { _ = tty.Close() }()
					targetDesc := bundleID
					if targetDesc == "" {
						targetDesc = "all configured bundles"
					}
					_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "Update %s? [y/N] ", targetDesc)
					var answer string
					_, _ = fmt.Fscanln(tty, &answer)
					if !strings.EqualFold(strings.TrimSpace(answer), "y") && !strings.EqualFold(strings.TrimSpace(answer), "yes") {
						return clierror.New("SW_PROVIDER_UPDATE_CANCELLED", "bundle update cancelled")
					}
				}
			}
			results, err := providerUpdate(cmd, options, daemon, updateRequest{
				Bundle:   bundleID,
				Registry: registryName,
				Ref:      reference,
				Version:  version,
				Promote:  promote,
				Offline:  offline,
			})
			if err != nil {
				return err
			}
			if structured(options.format) {
				if len(results) == 1 && bundleID != "" {
					return encodeOutput(cmd.OutOrStdout(), options.format, results[0])
				}
				return encodeOutput(cmd.OutOrStdout(), options.format, results)
			}
			for _, res := range results {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Updated %s to %s (%s, class=%s).\n", res.Bundle, res.Version, res.ToGeneration, res.Class)
			}
			return nil
		},
	}
	command.Flags().StringVar(&registryName, "registry", "", "Named registry from config.toml bundle_registries")
	command.Flags().StringVar(&reference, "ref", "", "Explicit OCI/mirror/file:// reference to install")
	command.Flags().StringVar(&version, "version", "", "Target bundle version")
	command.Flags().BoolVar(&promote, "promote", false, "Promote to authoritative when trusted, signed, previously authoritative, and signed conformance passes")
	command.Flags().BoolVar(&offline, "offline", false, "Stage atomically on disk without contacting swd")
	command.Flags().BoolVar(&yes, "yes", false, "Skip interactive confirmation")
	return command
}

func newProviderRollbackCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var offline bool
	command := &cobra.Command{
		Use:   "rollback <bundle>",
		Short: "Roll back a bundle to its preserved .previous generation",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			res, err := providerRollback(cmd, options, daemon, strings.TrimSpace(args[0]), offline)
			if err != nil {
				return err
			}
			if structured(options.format) {
				return encodeOutput(cmd.OutOrStdout(), options.format, res)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Rolled back %s to %s (%s).\n", res.Bundle, res.Version, res.ToGeneration)
			return nil
		},
	}
	command.Flags().BoolVar(&offline, "offline", false, "Restore .previous/ on disk without contacting swd")
	return command
}

func newProviderLockCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	return &cobra.Command{
		Use:   "lock",
		Short: "Inspect installed bundles and write deterministic bundles.lock beside ~/.config/somewhere/config.toml",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			report, err := providerLockWithDaemon(options, daemon)
			if err != nil {
				return err
			}
			if structured(options.format) {
				return encodeOutput(cmd.OutOrStdout(), options.format, report)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Wrote %s (%d bundle(s)).\n", report.Path, report.Bundles)
			return nil
		},
	}
}

func configFilePath(options *globalOptions) (string, error) {
	if options != nil && options.configPath != "" {
		return options.configPath, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	return config.GlobalPath(home), nil
}

func hostPlatform() string {
	return runtime.GOOS + "/" + runtime.GOARCH
}

func sortedRegistryNames(cfg config.Config, only string) ([]string, error) {
	if only != "" {
		if _, ok := cfg.BundleRegistries[only]; !ok {
			return nil, clierror.New("SW_BUNDLE_REGISTRY_UNKNOWN", fmt.Sprintf("unknown bundle registry %q", only))
		}
		return []string{only}, nil
	}
	names := make([]string, 0, len(cfg.BundleRegistries))
	for name := range cfg.BundleRegistries {
		names = append(names, name)
	}
	sort.Strings(names)
	return names, nil
}

func providerSearch(ctx context.Context, cfg config.Config, registryFilter, query string) ([]bundleSearchHit, error) {
	names, err := sortedRegistryNames(cfg, registryFilter)
	if err != nil {
		return nil, err
	}
	var hits []bundleSearchHit
	needle := strings.ToLower(strings.TrimSpace(query))
	plat := hostPlatform()
	for _, regName := range names {
		reg := cfg.BundleRegistries[regName]
		found, err := searchOneRegistry(ctx, regName, reg, cfg.Bundles, needle, plat)
		if err != nil {
			return nil, err
		}
		hits = append(hits, found...)
	}
	sort.Slice(hits, func(i, j int) bool {
		if hits[i].Bundle != hits[j].Bundle {
			return hits[i].Bundle < hits[j].Bundle
		}
		if hits[i].Registry != hits[j].Registry {
			return hits[i].Registry < hits[j].Registry
		}
		return compareSemver(hits[i].Version, hits[j].Version) > 0
	})
	return hits, nil
}

func searchOneRegistry(ctx context.Context, regName string, reg config.BundleRegistryConfig, desired map[string]config.BundleDesiredConfig, needle, plat string) ([]bundleSearchHit, error) {
	kind := reg.EffectiveKind()
	switch kind {
	case "https":
		index, err := fetchMirrorIndex(ctx, reg.URL)
		if err != nil {
			return nil, err
		}
		var out []bundleSearchHit
		for _, entry := range index.Bundles {
			if entry.Platform != plat && entry.Platform != "any" {
				continue
			}
			if !matchesSearchQuery(needle, entry.Bundle, entry.Version, "") {
				continue
			}
			out = append(out, bundleSearchHit{
				Bundle:    entry.Bundle,
				Version:   entry.Version,
				Registry:  regName,
				Kind:      kind,
				Platform:  entry.Platform,
				Reference: strings.TrimRight(reg.URL, "/") + "/index.json",
			})
		}
		return out, nil
	case "oci":
		base := strings.TrimSuffix(strings.TrimRight(reg.URL, "/"), "/v2")
		repos, err := fetchOCICatalog(ctx, base)
		if err != nil {
			repos = fallbackOCIRepos(desired, needle)
			if len(repos) == 0 {
				return nil, err
			}
		}
		var out []bundleSearchHit
		for _, repo := range repos {
			if needle != "" && !strings.Contains(strings.ToLower(repo), needle) {
				continue
			}
			tags, err := fetchOCITags(ctx, base, repo)
			if err != nil {
				continue
			}
			bundleName := repoBundleName(repo)
			for _, tag := range tags {
				if !matchesSearchQuery(needle, bundleName, tag, repo+":"+tag) {
					continue
				}
				out = append(out, bundleSearchHit{
					Bundle:    bundleName,
					Version:   tag,
					Registry:  regName,
					Kind:      kind,
					Platform:  plat,
					Reference: repo + ":" + tag,
				})
			}
		}
		return out, nil
	case "local":
		return searchLocalRegistry(regName, reg.URL, needle, plat)
	case "proget":
		return searchProGetRegistry(ctx, regName, reg.URL, desired, needle, plat)
	default:
		return nil, clierror.New("SW_BUNDLE_REGISTRY_INVALID", fmt.Sprintf("unsupported registry kind %q", kind))
	}
}

func matchesSearchQuery(needle, bundle, version, ref string) bool {
	if needle == "" {
		return true
	}
	return strings.Contains(strings.ToLower(bundle), needle) ||
		strings.Contains(strings.ToLower(version), needle) ||
		strings.Contains(strings.ToLower(ref), needle)
}

func repoBundleName(repo string) string {
	if idx := strings.LastIndex(repo, "/"); idx >= 0 && idx+1 < len(repo) {
		return repo[idx+1:]
	}
	return repo
}

func fallbackOCIRepos(desired map[string]config.BundleDesiredConfig, needle string) []string {
	seen := map[string]bool{}
	var out []string
	for id, d := range desired {
		if d.Reference != "" {
			_, repo, _ := parseOCIReference("https://localhost", d.Reference)
			if !seen[repo] {
				seen[repo] = true
				out = append(out, repo)
			}
		} else if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	if needle != "" && !seen[needle] && !strings.ContainsAny(needle, " \t") {
		out = append(out, needle)
	}
	sort.Strings(out)
	return out
}

func searchLocalRegistry(regName, rawURL, needle, plat string) ([]bundleSearchHit, error) {
	root := strings.TrimPrefix(rawURL, "file://")
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, clierror.New("SW_MODULE_UPGRADE_FETCH_FAILED", fmt.Sprintf("read local registry %s", root)).WithCause(err)
	}
	var out []bundleSearchHit
	inspectDir := func(dir string) {
		manifestText, err := os.ReadFile(filepath.Join(dir, "manifest.json")) // #nosec G304,G703 -- local registry manifest inside configured file:// directory.
		if err != nil {
			return
		}
		var m struct {
			Bundle  string `json:"bundle"`
			Version string `json:"version"`
		}
		if json.Unmarshal(manifestText, &m) != nil || m.Bundle == "" {
			return
		}
		if !matchesSearchQuery(needle, m.Bundle, m.Version, dir) {
			return
		}
		out = append(out, bundleSearchHit{
			Bundle:    m.Bundle,
			Version:   m.Version,
			Registry:  regName,
			Kind:      "local",
			Platform:  plat,
			Reference: "file://" + dir,
		})
	}
	inspectDir(root)
	for _, entry := range entries {
		if !entry.IsDir() || strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		sub := filepath.Join(root, entry.Name())
		if fileExists(filepath.Join(sub, "manifest.json")) {
			inspectDir(sub)
			continue
		}
		verEntries, err := os.ReadDir(sub)
		if err != nil {
			continue
		}
		for _, ver := range verEntries {
			if ver.IsDir() && !strings.HasPrefix(ver.Name(), ".") {
				inspectDir(filepath.Join(sub, ver.Name()))
			}
		}
	}
	return out, nil
}

func searchProGetRegistry(ctx context.Context, regName, rawURL string, desired map[string]config.BundleDesiredConfig, needle, plat string) ([]bundleSearchHit, error) {
	base := strings.TrimRight(rawURL, "/")
	var hits []bundleSearchHit
	var list struct {
		Artifacts []struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"artifacts"`
	}
	if body, err := fetchHTTPBytes(ctx, base+"/v1/artifacts", ""); err == nil && json.Unmarshal(body, &list) == nil {
		for _, a := range list.Artifacts {
			if matchesSearchQuery(needle, a.Name, a.Version, "") {
				hits = append(hits, bundleSearchHit{
					Bundle:   a.Name,
					Version:  a.Version,
					Registry: regName,
					Kind:     "proget",
					Platform: plat,
				})
			}
		}
		return hits, nil
	}
	for id, d := range desired {
		ver := d.Version
		if ver == "" {
			ver = "latest"
		}
		var resolved struct {
			Name    string `json:"name"`
			Version string `json:"version"`
			URL     string `json:"url"`
		}
		if body, err := fetchHTTPBytes(ctx, fmt.Sprintf("%s/v1/artifacts/%s/%s", base, url.PathEscape(id), url.PathEscape(ver)), ""); err == nil && json.Unmarshal(body, &resolved) == nil {
			if matchesSearchQuery(needle, resolved.Name, resolved.Version, resolved.URL) {
				hits = append(hits, bundleSearchHit{
					Bundle:    resolved.Name,
					Version:   resolved.Version,
					Registry:  regName,
					Kind:      "proget",
					Platform:  plat,
					Reference: resolved.URL,
				})
			}
		}
	}
	return hits, nil
}

func providerOutdated(ctx context.Context, options *globalOptions, daemon daemonPaths) ([]bundleOutdatedEntry, error) {
	cfgPath, err := configFilePath(options)
	if err != nil {
		return nil, err
	}
	roots, err := bundleReadRoots(options, daemon)
	if err != nil {
		return nil, err
	}
	lockPath := config.BundlesLockPathBeside(cfgPath)
	lock := config.NewBundlesLock()
	if loaded, err := config.ReadBundlesLock(lockPath); err == nil {
		lock = loaded
	}
	installedMap, err := scanInstalledBundlesInRoots(roots)
	if err != nil {
		return nil, err
	}

	allIDs := map[string]bool{}
	for id := range installedMap {
		allIDs[id] = true
	}
	for id := range lock.Bundles {
		allIDs[id] = true
	}
	for id := range options.config.Bundles {
		allIDs[id] = true
	}
	ids := make([]string, 0, len(allIDs))
	for id := range allIDs {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	if len(ids) == 0 {
		return nil, nil
	}

	hits, err := providerSearch(ctx, options.config, "", "")
	if err != nil && len(options.config.BundleRegistries) > 0 {
		return nil, err
	}

	out := make([]bundleOutdatedEntry, 0, len(ids))
	for _, id := range ids {
		installedVer := ""
		if inst, ok := installedMap[id]; ok {
			installedVer = inst.Version
		} else if locked, ok := lock.Bundles[id]; ok {
			installedVer = locked.Version
		}
		desired := options.config.Bundles[id]
		locked := lock.Bundles[id]
		preferredReg := firstNonEmpty(desired.Registry, locked.Registry)

		var best *bundleSearchHit
		for i := range hits {
			h := &hits[i]
			if h.Bundle != id {
				continue
			}
			if preferredReg != "" && h.Registry != preferredReg {
				continue
			}
			if desired.Version != "" && h.Version != desired.Version {
				continue
			}
			if best == nil || compareSemver(h.Version, best.Version) > 0 {
				best = h
			}
		}

		entry := bundleOutdatedEntry{
			Bundle:           id,
			InstalledVersion: installedVer,
			Registry:         preferredReg,
		}
		if entry.InstalledVersion == "" {
			entry.InstalledVersion = "(none)"
		}
		if best == nil {
			entry.Status = "no-registry-match"
		} else {
			entry.AvailableVersion = best.Version
			entry.Registry = best.Registry
			entry.Reference = best.Reference
			if installedVer == "" {
				entry.Outdated = true
				entry.Status = "not-installed"
			} else if compareSemver(best.Version, installedVer) > 0 || (best.Version != installedVer && desired.Version == best.Version) {
				entry.Outdated = true
				entry.Status = "update-available"
			} else {
				entry.Status = "up-to-date"
			}
		}
		out = append(out, entry)
	}
	return out, nil
}

type updateRequest struct {
	Bundle   string
	Registry string
	Ref      string
	Version  string
	Promote  bool
	Offline  bool
}

func providerUpdate(cmd *cobra.Command, options *globalOptions, daemon daemonPaths, req updateRequest) ([]moduleUpgradeResult, error) {
	cfgDir, err := configDir(options)
	if err != nil {
		return nil, err
	}
	cfgPath, err := configFilePath(options)
	if err != nil {
		return nil, err
	}
	bundlesRoot, err := canonicalBundlesRoot(options, daemon)
	if err != nil {
		return nil, err
	}
	readRoots, err := bundleReadRoots(options, daemon)
	if err != nil {
		return nil, err
	}

	var targets []string
	if req.Bundle != "" {
		if err := validateBundleID(req.Bundle); err != nil {
			return nil, err
		}
		targets = []string{req.Bundle}
	} else {
		for id := range options.config.Bundles {
			targets = append(targets, id)
		}
		sort.Strings(targets)
		if len(targets) == 0 {
			installedMap, scanErr := scanInstalledBundlesInRoots(readRoots)
			if scanErr != nil {
				return nil, scanErr
			}
			for id := range installedMap {
				targets = append(targets, id)
			}
			sort.Strings(targets)
		}
		if len(targets) == 0 {
			return nil, clierror.New("SW_BUNDLE_NONE", "no bundles configured in ~/.config/somewhere/config.toml or installed under bundles/")
		}
	}

	var access daemonAccess
	daemonOnline := false
	if !req.Offline {
		var openErr error
		access, openErr = daemon.open(cmd)
		if openErr == nil {
			daemonOnline = true
		} else if !isDaemonUnreachableErr(openErr) {
			return nil, openErr
		}
	}

	results := make([]moduleUpgradeResult, 0, len(targets))
	for _, id := range targets {
		if err := validateBundleID(id); err != nil {
			return nil, err
		}
		desired := options.config.Bundles[id]
		registryName := firstNonEmpty(req.Registry, desired.Registry)
		reference := firstNonEmpty(req.Ref, desired.Reference)
		version := firstNonEmpty(req.Version, desired.Version)
		trust := desired.EffectiveTrust()

		var res moduleUpgradeResult
		if daemonOnline {
			args := map[string]any{
				"bundle": id,
				"action": "upgrade",
			}
			if registryName != "" {
				args["registry"] = registryName
			}
			if reference != "" {
				args["reference"] = reference
			}
			if version != "" {
				args["version"] = version
			}
			if trust != "" {
				args["trust"] = trust
			}
			if req.Promote {
				args["promote_authoritative"] = true
			}
			res, err = invokeModuleUpgrade(cmd.Context(), access, args)
			if err != nil {
				return nil, err
			}
			if bundleDir, dirErr := resolveExistingBundleDir(readRoots, id); dirErr == nil {
				if _, ok := resolveActiveBundleDir(bundleDir); ok {
					if err := upsertBundleLockFromDir(cfgPath, bundleDir, id, registryName, reference); err != nil {
						return nil, err
					}
				}
			}
		} else {
			res, err = updateBundleOffline(cmd.Context(), bundlesRoot, cfgDir, cfgPath, options.config, id, registryName, reference, version, trust, req.Promote)
			if err != nil {
				return nil, err
			}
		}
		results = append(results, res)
	}
	return results, nil
}

func providerRollback(cmd *cobra.Command, options *globalOptions, daemon daemonPaths, bundleID string, offline bool) (moduleUpgradeResult, error) {
	if err := validateBundleID(bundleID); err != nil {
		return moduleUpgradeResult{}, err
	}
	cfgDir, err := configDir(options)
	if err != nil {
		return moduleUpgradeResult{}, err
	}
	cfgPath, err := configFilePath(options)
	if err != nil {
		return moduleUpgradeResult{}, err
	}
	bundlesRoot, err := canonicalBundlesRoot(options, daemon)
	if err != nil {
		return moduleUpgradeResult{}, err
	}
	readRoots, err := bundleReadRoots(options, daemon)
	if err != nil {
		return moduleUpgradeResult{}, err
	}

	if !offline {
		access, openErr := daemon.open(cmd)
		if openErr == nil {
			res, err := invokeModuleUpgrade(cmd.Context(), access, map[string]any{
				"bundle": bundleID,
				"action": "rollback",
			})
			if err != nil {
				return moduleUpgradeResult{}, err
			}
			if bundleDir, dirErr := resolveExistingBundleDir(readRoots, bundleID); dirErr == nil {
				if _, ok := resolveActiveBundleDir(bundleDir); ok {
					desired := options.config.Bundles[bundleID]
					if err := upsertBundleLockFromDir(cfgPath, bundleDir, bundleID, desired.Registry, desired.Reference); err != nil {
						return moduleUpgradeResult{}, err
					}
				}
			}
			return res, nil
		} else if !isDaemonUnreachableErr(openErr) {
			return moduleUpgradeResult{}, openErr
		}
	}

	return rollbackBundleOffline(cmd.Context(), bundlesRoot, cfgDir, cfgPath, options.config, bundleID)
}

func providerLock(options *globalOptions) (bundleLockReport, error) {
	return providerLockWithDaemon(options, daemonPaths{})
}

func providerLockWithDaemon(options *globalOptions, daemon daemonPaths) (bundleLockReport, error) {
	cfgPath, err := configFilePath(options)
	if err != nil {
		return bundleLockReport{}, err
	}
	roots, err := bundleReadRoots(options, daemon)
	if err != nil {
		return bundleLockReport{}, err
	}
	lockPath := config.BundlesLockPathBeside(cfgPath)

	bundlesLockMu.Lock()
	defer bundlesLockMu.Unlock()
	unlockLockFile, err := lockBundlesLockFile(lockPath)
	if err != nil {
		return bundleLockReport{}, err
	}
	defer unlockLockFile()

	existing := config.NewBundlesLock()
	if loaded, readErr := config.ReadBundlesLock(lockPath); readErr == nil {
		existing = loaded
	}

	next := config.NewBundlesLock()
	for _, bundlesDir := range roots {
		entries, err := os.ReadDir(bundlesDir)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return bundleLockReport{}, clierror.New("SW_BUNDLE_READ_FAILED", fmt.Sprintf("read %s", bundlesDir)).WithCause(err)
		}
		for _, entry := range entries {
			if !entry.IsDir() || strings.HasPrefix(entry.Name(), ".") {
				continue
			}
			id := entry.Name()
			if _, already := next.Bundles[id]; already {
				continue
			}
			if err := validateBundleID(id); err != nil {
				continue
			}
			dir, err := safeBundleDir(bundlesDir, id)
			if err != nil {
				continue
			}
			desired := options.config.Bundles[id]
			prev := existing.Bundles[id]
			reg := firstNonEmpty(desired.Registry, prev.Registry)
			ref := firstNonEmpty(desired.Reference, prev.Reference)
			locked, err := lockedBundleFromDir(dir, id, reg, ref)
			if err != nil {
				return bundleLockReport{}, err
			}
			next.Bundles[id] = locked
		}
	}

	if err := config.WriteBundlesLock(lockPath, next); err != nil {
		return bundleLockReport{}, err
	}
	return bundleLockReport{
		Path:    lockPath,
		Bundles: len(next.Bundles),
		Lock:    next,
	}, nil
}

func invokeModuleUpgrade(ctx context.Context, access daemonAccess, args map[string]any) (moduleUpgradeResult, error) {
	key, err := newIntentKey()
	if err != nil {
		return moduleUpgradeResult{}, err
	}
	op, _, authority, err := access.submitRoot(ctx, capability.KernelModuleUpgradeV1, key, false, args)
	if err != nil {
		return moduleUpgradeResult{}, refusedAt(err)
	}
	if !terminal(op.State) {
		op, err = followWithApproval(ctx, nil, access.client, op.ID, authority, nil)
		if err != nil {
			return moduleUpgradeResult{}, refusedAt(err)
		}
	}
	if op.State != contract.OperationStateSucceeded {
		return moduleUpgradeResult{}, operationFailureError(op)
	}
	op, _, err = access.client.hydrateOutputPointer(ctx, op)
	if err != nil {
		return moduleUpgradeResult{}, err
	}
	if op.Result == nil {
		return moduleUpgradeResult{}, nil
	}
	raw, err := json.Marshal(*op.Result)
	if err != nil {
		return moduleUpgradeResult{}, err
	}
	var out moduleUpgradeResult
	if err := json.Unmarshal(raw, &out); err != nil {
		return moduleUpgradeResult{}, err
	}
	return out, nil
}

func isDaemonUnreachableErr(err error) bool {
	var typed *clierror.Error
	return errors.As(err, &typed) && (typed.Code == "SW_DAEMON_NOT_INSTALLED" || typed.Code == "SW_DAEMON_UNAVAILABLE")
}

func updateBundleOffline(
	ctx context.Context,
	bundlesRoot, cfgDir, cfgPath string,
	cfg config.Config,
	bundleID, registryName, reference, version, trust string,
	promote bool,
) (moduleUpgradeResult, error) {
	if err := validateBundleID(bundleID); err != nil {
		return moduleUpgradeResult{}, err
	}
	fetched, err := fetchBundleFromRegistry(ctx, cfg, bundleID, registryName, reference, version)
	if err != nil {
		return moduleUpgradeResult{}, err
	}

	var manifest struct {
		Bundle  string `json:"bundle"`
		Version string `json:"version"`
	}
	if err := json.Unmarshal(fetched.ManifestJSON, &manifest); err != nil {
		return moduleUpgradeResult{}, clierror.New("SW_MODULE_UPGRADE_FETCH_FAILED", "manifest.json is invalid").WithCause(err)
	}
	if manifest.Bundle == "" || (bundleID != "" && manifest.Bundle != bundleID) {
		return moduleUpgradeResult{}, clierror.New("SW_MODULE_UPGRADE_FETCH_FAILED", fmt.Sprintf("fetched manifest bundle %q does not match requested %q", manifest.Bundle, bundleID))
	}
	if err := validateExecutableName(fetched.ExecutableName); err != nil {
		return moduleUpgradeResult{}, err
	}
	if manifest.Version == "" {
		manifest.Version = fetched.Version
	}
	if manifest.Version == "" {
		manifest.Version = "0.0.0"
	}
	var schemasObj map[string]any
	if err := json.Unmarshal(fetched.SchemasJSON, &schemasObj); err != nil {
		return moduleUpgradeResult{}, clierror.New("SW_MODULE_UPGRADE_FETCH_FAILED", "schemas.json is invalid").WithCause(err)
	}

	manifestDigest, err := kernel.DigestOf(json.RawMessage(fetched.ManifestJSON))
	if err != nil {
		return moduleUpgradeResult{}, clierror.New("SW_MODULE_UPGRADE_FETCH_FAILED", "manifest.json digest failed").WithCause(err)
	}
	schemasDigest, err := kernel.DigestOf(json.RawMessage(fetched.SchemasJSON))
	if err != nil {
		return moduleUpgradeResult{}, clierror.New("SW_MODULE_UPGRADE_FETCH_FAILED", "schemas.json digest failed").WithCause(err)
	}
	genDigest, err := computeBundleGeneration(string(manifestDigest), fetched.ExecutableSHA256)
	if err != nil {
		return moduleUpgradeResult{}, clierror.New("SW_MODULE_UPGRADE_FETCH_FAILED", "compute bundle generation failed").WithCause(err)
	}

	bundleDir, err := safeBundleDir(bundlesRoot, bundleID)
	if err != nil {
		return moduleUpgradeResult{}, err
	}

	statement, err := bundleStatement(fetched.ManifestJSON, fetched.SchemasJSON, fetched.ExecutableSHA256)
	if err != nil {
		return moduleUpgradeResult{}, clierror.New("SW_MODULE_UPGRADE_FETCH_FAILED", "build bundle signature statement").WithCause(err)
	}

	stagingDir, err := os.MkdirTemp("", "sw-bundle-stage-*")
	if err != nil {
		return moduleUpgradeResult{}, err
	}
	defer func() { _ = os.RemoveAll(stagingDir) }()

	signersPath := filepath.Join(cfgDir, bundleSigners)
	verifiedSigner := fetched.Signer
	if len(fetched.BundleSig) == 0 {
		if promote {
			return moduleUpgradeResult{}, clierror.New("SW_MODULE_UPGRADE_PROMOTION_REFUSED", "bundle is missing bundle.sig")
		}
		return moduleUpgradeResult{}, clierror.New("SW_EXTENSION_SIGNATURE", "bundle is missing bundle.sig")
	}
	if err := atomicfile.Write(filepath.Join(stagingDir, bundleSignature), fetched.BundleSig, 0o600, 0o750); err != nil {
		return moduleUpgradeResult{}, err
	}
	principal, sigErr := verifyBundle(ctx, stagingDir, signersPath, statement)
	if sigErr != nil {
		if promote {
			return moduleUpgradeResult{}, clierror.New("SW_MODULE_UPGRADE_PROMOTION_REFUSED", sigErr.Error()).WithCause(sigErr)
		}
		return moduleUpgradeResult{}, sigErr
	}
	sigVerified := true
	if verifiedSigner == "" {
		verifiedSigner = principal
	} else if verifiedSigner != principal {
		return moduleUpgradeResult{}, clierror.New("SW_EXTENSION_SIGNATURE", fmt.Sprintf("bundle.sig signer %q does not match recorded %q", principal, verifiedSigner))
	}

	conformanceDigest := ""
	conformanceOK := false
	conformanceDetail := "missing conformance.json"
	if len(fetched.ConformanceJSON) > 0 {
		if len(fetched.ConformanceSig) > 0 {
			if ok, detail := verifyConformanceArtifact(ctx, bundleID, fetched.ConformanceJSON, fetched.ConformanceSig, signersPath, genDigest, fetched.ExecutableSHA256); ok {
				sum := sha256.Sum256(fetched.ConformanceJSON)
				conformanceDigest = "sha256:" + hex.EncodeToString(sum[:])
				conformanceOK = true
				conformanceDetail = detail
			} else {
				conformanceDetail = detail
			}
		} else {
			conformanceDetail = "missing conformance.sig"
		}
	}

	installRec := bundleInstallRecord{
		Executable:       fetched.ExecutableName,
		ExecutableSHA256: fetched.ExecutableSHA256,
		Trust:            trust,
		Signer:           verifiedSigner,
		Conformance:      conformanceDigest,
	}
	installBytes, err := json.MarshalIndent(installRec, "", "  ")
	if err != nil {
		return moduleUpgradeResult{}, err
	}
	installBytes = append(installBytes, '\n')

	stagedFiles := map[string]bundleFileSpec{
		"manifest.json":        {data: fetched.ManifestJSON, mode: 0o444},
		"schemas.json":         {data: fetched.SchemasJSON, mode: 0o444},
		"install.json":         {data: installBytes, mode: 0o444},
		fetched.ExecutableName: {data: fetched.ExecutableBytes, mode: 0o555},
	}
	if len(fetched.BundleSig) > 0 {
		stagedFiles[bundleSignature] = bundleFileSpec{data: fetched.BundleSig, mode: 0o444}
	}
	if len(fetched.ConformanceJSON) > 0 {
		stagedFiles[conformanceFile] = bundleFileSpec{data: fetched.ConformanceJSON, mode: 0o444}
	}
	if len(fetched.ConformanceSig) > 0 {
		stagedFiles[bundleConformanceSig] = bundleFileSpec{data: fetched.ConformanceSig, mode: 0o444}
	}

	// Acquire the per-bundle interprocess lock BEFORE reading prior generation and promotion
	// evidence so concurrent online/offline publishers cannot race on state or promotion.
	bundlesLockMu.Lock()
	defer bundlesLockMu.Unlock()
	unlockBundle, err := lockBundleDir(bundleDir)
	if err != nil {
		return moduleUpgradeResult{}, err
	}
	defer unlockBundle()

	var fromGen *string
	var priorClass bundleClassRecord
	hasPriorAuthoritative := false
	priorSourceDir := bundleDir
	if existing, readErr := lockedBundleFromDir(bundleDir, bundleID, registryName, reference); readErr == nil {
		g := existing.BundleGeneration
		fromGen = &g
		if rec, ok := readBundleClass(bundleDir, g); ok && rec.Class == "authoritative" {
			priorClass = rec
			hasPriorAuthoritative = true
		}
	} else if legacyDir, legErr := safeBundleDir(filepath.Join(cfgDir, "bundles"), bundleID); legErr == nil && legacyDir != bundleDir {
		if existing, legReadErr := lockedBundleFromDir(legacyDir, bundleID, registryName, reference); legReadErr == nil {
			g := existing.BundleGeneration
			fromGen = &g
			priorSourceDir = legacyDir
			if rec, ok := readBundleClass(legacyDir, g); ok && rec.Class == "authoritative" {
				priorClass = rec
				hasPriorAuthoritative = true
			}
		}
	}
	_ = priorSourceDir

	canPromote := trust == "trusted" && sigVerified && hasPriorAuthoritative && conformanceOK
	autoPromoted := canPromote
	if promote && !canPromote {
		return moduleUpgradeResult{}, clierror.New("SW_MODULE_UPGRADE_PROMOTION_REFUSED",
			fmt.Sprintf("refusing authoritative promotion for %s: trust=%s, bundle_sig_verified=%v, prior_authoritative=%v, conformance=%s",
				bundleID, trust, sigVerified, hasPriorAuthoritative, conformanceDetail))
	}

	finalClass := "evidence_only"
	var promotedClass *bundleClassRecord
	if autoPromoted {
		finalClass = "authoritative"
		classRec := bundleClassRecord{
			Class:      "authoritative",
			Generation: genDigest,
			Chain:      priorClass.Chain,
			Report:     conformanceDigest,
		}
		promotedClass = &classRec
	}

	previousPreserved, err := commitContentAddressedBundleWithSigners(
		ctx,
		signersPath,
		bundleDir,
		bundleID,
		genDigest,
		fetched.ExecutableName,
		stagedFiles,
		true,
	)
	if err != nil {
		return moduleUpgradeResult{}, err
	}
	if promotedClass != nil {
		if err := writeBundleClassSidecar(bundleDir, genDigest, *promotedClass); err != nil {
			return moduleUpgradeResult{}, err
		}
	}

	resolvedRef := firstNonEmpty(reference, fetched.ResolvedReference)
	locked := config.LockedBundle{
		Version:           manifest.Version,
		Registry:          registryName,
		Reference:         resolvedRef,
		Platform:          hostPlatform(),
		Trust:             trust,
		Signer:            verifiedSigner,
		BundleGeneration:  genDigest,
		ManifestDigest:    string(manifestDigest),
		SchemasDigest:     string(schemasDigest),
		ExecutableSHA256:  fetched.ExecutableSHA256,
		ConformanceDigest: conformanceDigest,
	}
	if err := upsertBundleLockEntryLocked(cfgPath, bundleID, locked); err != nil {
		return moduleUpgradeResult{}, err
	}

	return moduleUpgradeResult{
		Bundle:            bundleID,
		Action:            "upgrade",
		FromGeneration:    fromGen,
		ToGeneration:      genDigest,
		Version:           manifest.Version,
		Trust:             trust,
		Class:             finalClass,
		AutoPromoted:      autoPromoted,
		PreviousPreserved: previousPreserved,
		RolledBack:        false,
		Evidence: map[string]any{
			"bundle_sig_verified": sigVerified,
			"signer":              verifiedSigner,
			"conformance_ok":      conformanceOK,
			"conformance_detail":  conformanceDetail,
			"reference":           resolvedRef,
			"offline":             true,
		},
	}, nil
}

func rollbackBundleOffline(ctx context.Context, bundlesRoot, cfgDir, cfgPath string, cfg config.Config, bundleID string) (moduleUpgradeResult, error) {
	if err := validateBundleID(bundleID); err != nil {
		return moduleUpgradeResult{}, err
	}
	bundleDir, err := safeBundleDir(bundlesRoot, bundleID)
	if err != nil {
		return moduleUpgradeResult{}, err
	}
	bundlesLockMu.Lock()
	defer bundlesLockMu.Unlock()

	unlockBundle, err := lockBundleDir(bundleDir)
	if err != nil {
		return moduleUpgradeResult{}, err
	}
	defer unlockBundle()

	previousDir := filepath.Join(bundleDir, bundlePreviousDir)
	if !fileExists(filepath.Join(previousDir, "manifest.json")) {
		return moduleUpgradeResult{}, clierror.New("SW_MODULE_UPGRADE_NO_PREVIOUS", fmt.Sprintf("%s has no .previous generation to roll back to", bundleID))
	}

	var fromGen *string
	if cur, err := lockedBundleFromDir(bundleDir, bundleID, "", ""); err == nil {
		g := cur.BundleGeneration
		fromGen = &g
	}

	// Determine current host config trust tier (Option A) BEFORE validating .previous
	// so a formerly trusted unsigned backup cannot be committed under a host downgrade
	// to untrusted or consume .previous on refusal.
	desired := cfg.Bundles[bundleID]
	hostTrust := desired.EffectiveTrust()

	prevMeta, err := readInstalledMetadataFromDir(previousDir, bundleID)
	if err != nil {
		return moduleUpgradeResult{}, clierror.New("SW_MODULE_UPGRADE_ROLLED_BACK", fmt.Sprintf(".previous invalid: %v", err)).WithCause(err)
	}
	prevLocked, err := lockedBundleFromPayloadDir(previousDir, bundleID, "", "")
	if err != nil {
		return moduleUpgradeResult{}, clierror.New("SW_MODULE_UPGRADE_ROLLED_BACK", fmt.Sprintf(".previous invalid: %v", err)).WithCause(err)
	}
	verifiedSigner := ""
	if prevLocked.Signer != "" || prevLocked.Trust == "untrusted" || hostTrust == "untrusted" {
		manifestBytes, err := os.ReadFile(filepath.Join(previousDir, "manifest.json")) // #nosec G304 -- .previous manifest.
		if err != nil {
			return moduleUpgradeResult{}, err
		}
		schemasBytes, err := os.ReadFile(filepath.Join(previousDir, "schemas.json")) // #nosec G304 -- .previous schemas.
		if err != nil {
			return moduleUpgradeResult{}, err
		}
		statement, err := bundleStatement(manifestBytes, schemasBytes, prevLocked.ExecutableSHA256)
		if err != nil {
			return moduleUpgradeResult{}, err
		}
		principal, sigErr := verifyBundle(ctx, previousDir, filepath.Join(cfgDir, bundleSigners), statement)
		if sigErr != nil {
			return moduleUpgradeResult{}, clierror.New("SW_EXTENSION_SIGNATURE", fmt.Sprintf(".previous signature invalid: %v", sigErr)).WithCause(sigErr)
		}
		if strings.TrimSpace(prevMeta.Signer) != "" && principal != strings.TrimSpace(prevMeta.Signer) {
			return moduleUpgradeResult{}, clierror.New(
				"SW_EXTENSION_SIGNATURE",
				fmt.Sprintf(".previous signer %q does not match verified signature principal %q", prevMeta.Signer, principal),
			)
		}
		verifiedSigner = principal
	}

	restoredFiles, err := readNonDotBundleFiles(previousDir)
	if err != nil {
		return moduleUpgradeResult{}, err
	}
	prevLocked.Trust = hostTrust
	effectiveSigner := firstNonEmpty(verifiedSigner, prevMeta.Signer)
	if effectiveSigner != "" {
		prevLocked.Signer = effectiveSigner
	}
	installMap := map[string]any{}
	if instSpec, ok := restoredFiles["install.json"]; ok {
		if err := json.Unmarshal(instSpec.data, &installMap); err != nil {
			return moduleUpgradeResult{}, clierror.New("SW_MODULE_UPGRADE_ROLLED_BACK", fmt.Sprintf(".previous install.json invalid: %v", err)).WithCause(err)
		}
	}
	installMap["executable"] = prevMeta.Executable
	installMap["executable_sha256"] = prevMeta.ExecutableSHA256
	installMap["trust"] = hostTrust
	if effectiveSigner != "" {
		installMap["signer"] = effectiveSigner
	}
	// Revalidate historical conformance.json against the rolled-back generation and
	// executable SHA-256 before preserving conformance metadata on disk or in bundles.lock.
	keepConformance := false
	if confSpec, hasConfFile := restoredFiles[conformanceFile]; hasConfFile && len(confSpec.data) > 0 {
		if recordedRaw, hasRecorded := installMap["conformance"]; hasRecorded {
			if recordedDigest, ok := recordedRaw.(string); ok {
				if verifiedDigest, vErr := verifyInstallConformanceReport(confSpec.data, bundleID, prevLocked.BundleGeneration, prevMeta.ExecutableSHA256); vErr == nil && strings.TrimSpace(recordedDigest) == verifiedDigest {
					installMap["conformance"] = verifiedDigest
					prevLocked.ConformanceDigest = verifiedDigest
					keepConformance = true
				}
			}
		}
	}
	if !keepConformance {
		delete(installMap, "conformance")
		delete(restoredFiles, conformanceFile)
		delete(restoredFiles, bundleConformanceSig)
		prevLocked.ConformanceDigest = ""
	}
	installBytes, err := json.MarshalIndent(installMap, "", "  ")
	if err != nil {
		return moduleUpgradeResult{}, err
	}
	restoredFiles["install.json"] = bundleFileSpec{data: append(installBytes, '\n'), mode: 0o444}
	if _, err := commitContentAddressedBundleWithSigners(
		ctx,
		filepath.Join(cfgDir, bundleSigners),
		bundleDir,
		bundleID,
		prevLocked.BundleGeneration,
		prevMeta.Executable,
		restoredFiles,
		false,
	); err != nil {
		return moduleUpgradeResult{}, err
	}
	if hostTrust == "trusted" {
		if classSpec, ok := restoredFiles[bundleClassFile]; ok {
			var c bundleClassRecord
			if json.Unmarshal(classSpec.data, &c) == nil && c.Generation == prevLocked.BundleGeneration && c.Class != "" {
				_ = writeBundleClassSidecar(bundleDir, prevLocked.BundleGeneration, c)
			}
		}
	} else {
		// Remove any surviving authoritative sidecar for the restored generation so Rust
		// provider boot cannot derive authoritative class after a host trust downgrade.
		if err := clearBundleClassSidecar(bundleDir, prevLocked.BundleGeneration); err != nil {
			return moduleUpgradeResult{}, err
		}
	}
	removeDirForce(previousDir)

	existingLock := config.NewBundlesLock()
	if loaded, readErr := config.ReadBundlesLock(config.BundlesLockPathBeside(cfgPath)); readErr == nil {
		existingLock = loaded
	}
	prevEntry := existingLock.Bundles[bundleID]
	prevLocked.Registry = firstNonEmpty(desired.Registry, prevEntry.Registry)
	prevLocked.Reference = firstNonEmpty(desired.Reference, prevEntry.Reference)

	if err := upsertBundleLockEntryLocked(cfgPath, bundleID, prevLocked); err != nil {
		return moduleUpgradeResult{}, err
	}

	finalClass := "evidence_only"
	if hostTrust == "trusted" {
		if rec, ok := readBundleClass(bundleDir, prevLocked.BundleGeneration); ok && rec.Class == "authoritative" {
			finalClass = "authoritative"
		}
	}

	return moduleUpgradeResult{
		Bundle:            bundleID,
		Action:            "rollback",
		FromGeneration:    fromGen,
		ToGeneration:      prevLocked.BundleGeneration,
		Version:           prevLocked.Version,
		Trust:             prevLocked.Trust,
		Class:             finalClass,
		AutoPromoted:      false,
		PreviousPreserved: false,
		RolledBack:        true,
		Evidence: map[string]any{
			"restored_from": previousDir,
			"offline":       true,
		},
	}, nil
}

func readNonDotBundleFiles(dir string) (map[string]bundleFileSpec, error) {
	if err := rejectSymlinkDir(dir); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	files := make(map[string]bundleFileSpec, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") || entry.IsDir() {
			continue
		}
		if err := validateExecutableName(name); err != nil {
			return nil, err
		}
		path := filepath.Join(dir, name)
		info, err := os.Lstat(path)
		if err != nil {
			return nil, err
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return nil, clierror.New("SW_BUNDLE_INVALID", fmt.Sprintf("refusing symlink or non-regular file %s in bundle directory", path))
		}
		data, err := os.ReadFile(path) // #nosec G304 -- validated regular file inside operator bundles dir.
		if err != nil {
			return nil, err
		}
		mode := info.Mode().Perm()
		if mode == 0 {
			mode = 0o444
		}
		files[name] = bundleFileSpec{data: data, mode: mode}
	}
	return files, nil
}

func upsertBundleLockFromDir(cfgPath, bundleDir, bundleID, registryName, reference string) error {
	bundlesLockMu.Lock()
	defer bundlesLockMu.Unlock()

	lockPath := config.BundlesLockPathBeside(cfgPath)
	unlockLockFile, err := lockBundlesLockFile(lockPath)
	if err != nil {
		return err
	}
	defer unlockLockFile()

	existing := config.NewBundlesLock()
	if loaded, readErr := config.ReadBundlesLock(lockPath); readErr == nil {
		existing = loaded
	}
	prev := existing.Bundles[bundleID]
	locked, err := lockedBundleFromDir(bundleDir, bundleID, firstNonEmpty(registryName, prev.Registry), firstNonEmpty(reference, prev.Reference))
	if err != nil {
		return err
	}
	existing.Bundles[bundleID] = locked
	return config.WriteBundlesLock(lockPath, existing)
}

func upsertBundleLockEntryLocked(cfgPath, bundleID string, entry config.LockedBundle) error {
	lockPath := config.BundlesLockPathBeside(cfgPath)
	unlockLockFile, err := lockBundlesLockFile(lockPath)
	if err != nil {
		return err
	}
	defer unlockLockFile()

	lock := config.NewBundlesLock()
	if loaded, readErr := config.ReadBundlesLock(lockPath); readErr == nil {
		lock = loaded
	}
	lock.Bundles[bundleID] = entry
	return config.WriteBundlesLock(lockPath, lock)
}

func scanInstalledBundlesInRoots(roots []string) (map[string]config.LockedBundle, error) {
	out := make(map[string]config.LockedBundle)
	for _, bundlesDir := range roots {
		entries, err := os.ReadDir(bundlesDir)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, clierror.New("SW_BUNDLE_READ_FAILED", fmt.Sprintf("read %s", bundlesDir)).WithCause(err)
		}
		for _, entry := range entries {
			if !entry.IsDir() || strings.HasPrefix(entry.Name(), ".") {
				continue
			}
			id := entry.Name()
			if _, exists := out[id]; exists {
				continue
			}
			dir, err := safeBundleDir(bundlesDir, id)
			if err != nil {
				continue
			}
			if locked, readErr := lockedBundleFromDir(dir, id, "", ""); readErr == nil {
				out[id] = locked
			}
		}
	}
	return out, nil
}

type installedBundleMetadata struct {
	Version           string
	Trust             string
	Signer            string
	ConformanceDigest string
	Executable        string
	ExecutableSHA256  string
}

func readInstalledMetadataFromDir(dir, expectedID string) (installedBundleMetadata, error) {
	manifestBytes, err := os.ReadFile(filepath.Join(dir, "manifest.json")) // #nosec G304 -- installed bundle manifest.
	if err != nil {
		return installedBundleMetadata{}, err
	}
	var m struct {
		Bundle  string `json:"bundle"`
		Version string `json:"version"`
	}
	if err := json.Unmarshal(manifestBytes, &m); err != nil {
		return installedBundleMetadata{}, fmt.Errorf("manifest.json: %w", err)
	}
	if expectedID != "" && m.Bundle != expectedID {
		return installedBundleMetadata{}, fmt.Errorf("manifest bundle %q does not match %q", m.Bundle, expectedID)
	}
	installBytes, err := os.ReadFile(filepath.Join(dir, "install.json")) // #nosec G304 -- installed bundle install.json.
	if err != nil {
		return installedBundleMetadata{}, err
	}
	var inst bundleInstallRecord
	if err := json.Unmarshal(installBytes, &inst); err != nil {
		return installedBundleMetadata{}, fmt.Errorf("install.json: %w", err)
	}
	if inst.Executable == "" || strings.ContainsAny(inst.Executable, `/\`) {
		return installedBundleMetadata{}, fmt.Errorf("install.json executable %q is invalid", inst.Executable)
	}
	exePath := filepath.Join(dir, inst.Executable)
	actualSHA, err := sha256File(exePath)
	if err != nil {
		return installedBundleMetadata{}, err
	}
	if inst.ExecutableSHA256 != "" && actualSHA != inst.ExecutableSHA256 {
		return installedBundleMetadata{}, clierror.New("SW_MODULE_UPGRADE_DIGEST_MISMATCH",
			fmt.Sprintf("%s executable sha256 mismatch: install.json has %s, disk has %s", expectedID, inst.ExecutableSHA256, actualSHA))
	}
	return installedBundleMetadata{
		Version:           m.Version,
		Trust:             inst.Trust,
		Signer:            inst.Signer,
		ConformanceDigest: inst.Conformance,
		Executable:        inst.Executable,
		ExecutableSHA256:  actualSHA,
	}, nil
}

func lockedBundleFromDir(dir, id, registryName, reference string) (config.LockedBundle, error) {
	resolved, ok, err := resolveActiveBundleDirChecked(dir)
	if err != nil {
		return config.LockedBundle{}, err
	}
	if !ok {
		return config.LockedBundle{}, clierror.New("SW_BUNDLE_READ_FAILED", fmt.Sprintf("no active bundle installed under %s", dir))
	}
	return lockedBundleFromPayloadDir(resolved, id, registryName, reference)
}

func lockedBundleFromPayloadDir(dir, id, registryName, reference string) (config.LockedBundle, error) {
	meta, err := readInstalledMetadataFromDir(dir, id)
	if err != nil {
		return config.LockedBundle{}, err
	}
	manifestBytes, err := os.ReadFile(filepath.Join(dir, "manifest.json")) // #nosec G304 -- installed bundle manifest.
	if err != nil {
		return config.LockedBundle{}, err
	}
	schemasBytes, err := os.ReadFile(filepath.Join(dir, "schemas.json")) // #nosec G304 -- installed bundle schemas.
	if err != nil {
		return config.LockedBundle{}, err
	}
	manifestDigest, err := kernel.DigestOf(json.RawMessage(manifestBytes))
	if err != nil {
		return config.LockedBundle{}, err
	}
	schemasDigest, err := kernel.DigestOf(json.RawMessage(schemasBytes))
	if err != nil {
		return config.LockedBundle{}, err
	}
	genDigest, err := computeBundleGeneration(string(manifestDigest), meta.ExecutableSHA256)
	if err != nil {
		return config.LockedBundle{}, err
	}
	conformanceDigest := meta.ConformanceDigest
	if conformanceDigest == "" {
		if confBytes, err := os.ReadFile(filepath.Join(dir, conformanceFile)); err == nil { // #nosec G304 -- installed conformance.json.
			sum := sha256.Sum256(confBytes)
			conformanceDigest = "sha256:" + hex.EncodeToString(sum[:])
		}
	}
	return config.LockedBundle{
		Version:           meta.Version,
		Registry:          registryName,
		Reference:         reference,
		Platform:          hostPlatform(),
		Trust:             meta.Trust,
		Signer:            meta.Signer,
		BundleGeneration:  genDigest,
		ManifestDigest:    string(manifestDigest),
		SchemasDigest:     string(schemasDigest),
		ExecutableSHA256:  meta.ExecutableSHA256,
		ConformanceDigest: conformanceDigest,
	}, nil
}

func computeBundleGeneration(manifestDigest, executableSHA256 string) (string, error) {
	return updater.BundleGenerationDigest(manifestDigest, executableSHA256)
}

func verifyConformanceArtifact(ctx context.Context, bundleID string, reportBytes, sigBytes []byte, signersPath, generation, executableSHA256 string) (bool, string) {
	rawSigners, err := os.ReadFile(signersPath) // #nosec G304 -- bundle-signers beside forge.yaml.
	if err != nil {
		return false, "missing bundle-signers"
	}
	conformanceSigners := buildConformanceAllowedSigners(string(rawSigners))
	if conformanceSigners == "" {
		return false, "no conformance signer in bundle-signers"
	}
	work, err := os.MkdirTemp("", "sw-conf-verify-*")
	if err != nil {
		return false, err.Error()
	}
	defer func() { _ = os.RemoveAll(work) }()
	sigPath := filepath.Join(work, bundleConformanceSig)
	if err := atomicfile.Write(sigPath, sigBytes, 0o600, 0o750); err != nil {
		return false, err.Error()
	}
	tempSignersPath := filepath.Join(work, bundleSigners)
	if err := atomicfile.Write(tempSignersPath, []byte(conformanceSigners), 0o600, 0o750); err != nil {
		return false, err.Error()
	}
	r := runner.ExecRunner{}
	found, err := r.Run(ctx, runner.Command{
		Name: "ssh-keygen",
		Args: []string{"-Y", "find-principals", "-s", sigPath, "-f", tempSignersPath},
	})
	if err != nil {
		return false, "conformance.sig signer not in bundle-signers"
	}
	principal := strings.TrimSpace(strings.SplitN(string(found.Stdout), "\n", 2)[0])
	verified := false
	for _, ns := range []string{conformanceNamespace, bundleNamespace} {
		_, vErr := r.Run(ctx, runner.Command{
			Name:  "ssh-keygen",
			Args:  []string{"-Y", "verify", "-f", tempSignersPath, "-I", principal, "-n", ns, "-s", sigPath},
			Stdin: bytes.NewReader(reportBytes),
		})
		if vErr == nil {
			verified = true
			break
		}
	}
	if !verified {
		return false, "conformance.sig invalid"
	}
	if _, err := verifyInstallConformanceReport(reportBytes, bundleID, generation, executableSHA256); err != nil {
		return false, err.Error()
	}
	return true, "verified"
}

// buildConformanceAllowedSigners adapts bundle-signers lines whose namespaces include
// forge-bundle or forge-conformance so ssh-keygen verifies both namespaces, matching
// daemon/extensions/src/signature.rs::verify_conformance.
func buildConformanceAllowedSigners(raw string) string {
	var out []string
	for line := range strings.SplitSeq(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) < 3 {
			continue
		}
		principals := fields[0]
		rest := strings.TrimSpace(trimmed[len(principals):])
		if strings.HasPrefix(rest, "ssh-") || strings.HasPrefix(rest, "ecdsa-") || strings.HasPrefix(rest, "sk-") {
			out = append(out, fmt.Sprintf("%s namespaces=%q %s", principals, conformanceNamespace+","+bundleNamespace, rest))
			continue
		}
		optPart, keyPart, ok := strings.Cut(rest, " ")
		if !ok {
			continue
		}
		keyPart = strings.TrimSpace(keyPart)
		if strings.Contains(strings.ToLower(optPart), "cert-authority") {
			continue
		}
		allowed := true
		for opt := range strings.SplitSeq(optPart, ",") {
			k, v, hasEq := strings.Cut(opt, "=")
			if hasEq && strings.EqualFold(k, "namespaces") {
				ns := strings.Trim(v, `"`)
				allowed = false
				for item := range strings.SplitSeq(ns, ",") {
					t := strings.TrimSpace(item)
					if t == bundleNamespace || t == conformanceNamespace {
						allowed = true
						break
					}
				}
			}
		}
		if allowed {
			out = append(out, fmt.Sprintf("%s namespaces=%q %s", principals, conformanceNamespace+","+bundleNamespace, keyPart))
		}
	}
	if len(out) == 0 {
		return ""
	}
	return strings.Join(out, "\n") + "\n"
}

func fetchBundleFromRegistry(ctx context.Context, cfg config.Config, bundleID, registryName, reference, version string) (fetchedBundleArtifact, error) {
	if strings.HasPrefix(reference, "file://") {
		return fetchLocalBundleDir(strings.TrimPrefix(reference, "file://"), reference)
	}
	var reg config.BundleRegistryConfig
	if registryName != "" {
		found, ok := cfg.BundleRegistries[registryName]
		if !ok {
			return fetchedBundleArtifact{}, clierror.New("SW_MODULE_UPGRADE_FETCH_FAILED", fmt.Sprintf("unknown bundle registry %q", registryName))
		}
		reg = found
	} else {
		names, err := sortedRegistryNames(cfg, "")
		if err != nil || len(names) == 0 {
			return fetchedBundleArtifact{}, clierror.New("SW_MODULE_UPGRADE_FETCH_FAILED", fmt.Sprintf("no bundle_registries configured for %s", bundleID))
		}
		reg = cfg.BundleRegistries[names[0]]
	}

	plat := hostPlatform()
	switch reg.EffectiveKind() {
	case "local":
		base := strings.TrimPrefix(reg.URL, "file://")
		dir := filepath.Join(base, bundleID)
		if version != "" && isDir(filepath.Join(dir, version)) {
			dir = filepath.Join(dir, version)
		}
		return fetchLocalBundleDir(dir, "file://"+dir)
	case "oci":
		targetRef := reference
		if targetRef == "" {
			ver := version
			if ver == "" {
				ver = "latest"
			}
			targetRef = bundleID + ":" + ver
		}
		return fetchOCIBundle(ctx, reg.URL, targetRef, plat)
	case "https":
		return fetchHTTPSMirrorBundle(ctx, reg.URL, bundleID, version, plat)
	case "proget":
		ver := version
		if ver == "" {
			ver = "latest"
		}
		return fetchProGetBundle(ctx, reg.URL, bundleID, ver)
	default:
		return fetchedBundleArtifact{}, clierror.New("SW_MODULE_UPGRADE_FETCH_FAILED", fmt.Sprintf("unsupported registry kind %q", reg.EffectiveKind()))
	}
}

func fetchOCIBundle(ctx context.Context, registryURL, reference, platform string) (fetchedBundleArtifact, error) {
	base, repo, tagOrDigest := parseOCIReference(registryURL, reference)
	manifestURL := fmt.Sprintf("%s/v2/%s/manifests/%s", base, repo, tagOrDigest)
	raw, err := fetchHTTPBytes(ctx, manifestURL, ociAcceptIndexManifest)
	if err != nil {
		return fetchedBundleArtifact{}, err
	}
	var parsed ociManifestPayload
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return fetchedBundleArtifact{}, clierror.New("SW_MODULE_UPGRADE_FETCH_FAILED", "OCI manifest decode failed").WithCause(err)
	}
	layers := parsed.Layers
	if len(parsed.Manifests) > 0 {
		wantOS, wantArch, _ := strings.Cut(platform, "/")
		var chosen *ociIndexEntry
		for i := range parsed.Manifests {
			m := &parsed.Manifests[i]
			if m.Platform != nil && m.Platform.OS == wantOS && m.Platform.Architecture == wantArch {
				chosen = m
				break
			}
		}
		if chosen == nil {
			for i := range parsed.Manifests {
				m := &parsed.Manifests[i]
				if m.Platform != nil && (m.Platform.OS == "any" || m.Platform.Architecture == "any") {
					chosen = m
					break
				}
			}
		}
		if chosen == nil {
			return fetchedBundleArtifact{}, clierror.New("SW_MODULE_UPGRADE_FETCH_FAILED", fmt.Sprintf("OCI index at %s has no platform entry for %s", manifestURL, platform))
		}
		subURL := fmt.Sprintf("%s/v2/%s/manifests/%s", base, repo, chosen.Digest)
		subRaw, err := fetchHTTPBytes(ctx, subURL, ociAcceptManifest)
		if err != nil {
			return fetchedBundleArtifact{}, err
		}
		var subManifest ociManifestPayload
		if err := json.Unmarshal(subRaw, &subManifest); err != nil {
			return fetchedBundleArtifact{}, clierror.New("SW_MODULE_UPGRADE_FETCH_FAILED", "OCI platform manifest decode failed").WithCause(err)
		}
		layers = subManifest.Layers
	}

	files := make(map[string][]byte, len(layers))
	exeName := ""
	for _, layer := range layers {
		title := layer.Annotations["org.opencontainers.image.title"]
		if title == "" {
			title = layer.Annotations["dev.fairlycertain.somewhere.bundle.file"]
		}
		if title == "" {
			return fetchedBundleArtifact{}, clierror.New("SW_MODULE_UPGRADE_FETCH_FAILED", fmt.Sprintf("OCI layer %s lacks org.opencontainers.image.title", layer.Digest))
		}
		blobURL := fmt.Sprintf("%s/v2/%s/blobs/%s", base, repo, layer.Digest)
		data, err := fetchHTTPBytes(ctx, blobURL, "")
		if err != nil {
			return fetchedBundleArtifact{}, err
		}
		if err := verifySHA256Blob(data, layer.Digest); err != nil {
			return fetchedBundleArtifact{}, err
		}
		if layer.Annotations["dev.fairlycertain.somewhere.bundle.executable"] == "true" {
			exeName = title
		}
		files[title] = data
	}
	return assembleFetchedBundle(files, exeName, reference)
}

func fetchHTTPSMirrorBundle(ctx context.Context, baseURL, bundleID, version, platform string) (fetchedBundleArtifact, error) {
	indexURL := strings.TrimRight(baseURL, "/") + "/index.json"
	index, err := fetchMirrorIndex(ctx, baseURL)
	if err != nil {
		return fetchedBundleArtifact{}, err
	}
	var chosen *mirrorBundleEntry
	for i := range index.Bundles {
		e := &index.Bundles[i]
		if e.Bundle != bundleID {
			continue
		}
		if version != "" && e.Version != version {
			continue
		}
		if e.Platform != platform && e.Platform != "any" {
			continue
		}
		if chosen == nil || compareSemver(e.Version, chosen.Version) > 0 {
			chosen = e
		}
	}
	if chosen == nil {
		return fetchedBundleArtifact{}, clierror.New("SW_MODULE_UPGRADE_FETCH_FAILED", fmt.Sprintf("mirror %s has no entry for %s on %s", indexURL, bundleID, platform))
	}

	fetchBlob := func(ref mirrorBlobRef) ([]byte, error) {
		targetURL, err := resolveRelativeURL(indexURL, ref.URL)
		if err != nil {
			return nil, clierror.New("SW_MODULE_UPGRADE_FETCH_FAILED", fmt.Sprintf("invalid mirror blob URL %q", ref.URL)).WithCause(err)
		}
		data, err := fetchHTTPBytes(ctx, targetURL, "")
		if err != nil {
			return nil, err
		}
		if err := verifySHA256Blob(data, ref.Digest); err != nil {
			return nil, err
		}
		return data, nil
	}

	files := map[string][]byte{}
	if files["manifest.json"], err = fetchBlob(chosen.Manifest); err != nil {
		return fetchedBundleArtifact{}, err
	}
	if files["schemas.json"], err = fetchBlob(chosen.Schemas); err != nil {
		return fetchedBundleArtifact{}, err
	}
	if files[chosen.ExecutableName], err = fetchBlob(chosen.Executable); err != nil {
		return fetchedBundleArtifact{}, err
	}
	if chosen.BundleSig != nil {
		if files[bundleSignature], err = fetchBlob(*chosen.BundleSig); err != nil {
			return fetchedBundleArtifact{}, err
		}
	}
	if chosen.Conformance != nil {
		if files[conformanceFile], err = fetchBlob(*chosen.Conformance); err != nil {
			return fetchedBundleArtifact{}, err
		}
	}
	if chosen.ConformanceSig != nil {
		if files[bundleConformanceSig], err = fetchBlob(*chosen.ConformanceSig); err != nil {
			return fetchedBundleArtifact{}, err
		}
	}
	return assembleFetchedBundle(files, chosen.ExecutableName, indexURL)
}

func fetchProGetBundle(ctx context.Context, baseURL, bundleID, version string) (fetchedBundleArtifact, error) {
	base := strings.TrimRight(baseURL, "/")
	resolveURL := fmt.Sprintf("%s/v1/artifacts/%s/%s", base, url.PathEscape(bundleID), url.PathEscape(version))
	locBytes, err := fetchHTTPBytes(ctx, resolveURL, "")
	if err != nil {
		return fetchedBundleArtifact{}, err
	}
	var loc struct {
		URL    string `json:"url"`
		Digest string `json:"digest"`
	}
	if err := json.Unmarshal(locBytes, &loc); err != nil {
		return fetchedBundleArtifact{}, clierror.New("SW_MODULE_UPGRADE_FETCH_FAILED", "proget resolve decode failed").WithCause(err)
	}
	envBytes, err := fetchHTTPBytes(ctx, loc.URL, "")
	if err != nil {
		return fetchedBundleArtifact{}, err
	}
	if loc.Digest != "" {
		if err := verifySHA256Blob(envBytes, loc.Digest); err != nil {
			return fetchedBundleArtifact{}, err
		}
	}
	var env progetBundleEnvelope
	if err := json.Unmarshal(envBytes, &env); err != nil {
		return fetchedBundleArtifact{}, clierror.New("SW_MODULE_UPGRADE_FETCH_FAILED", "proget bundle envelope decode failed").WithCause(err)
	}
	exeBytes, err := base64.StdEncoding.DecodeString(env.ExecutableBase64)
	if err != nil {
		return fetchedBundleArtifact{}, clierror.New("SW_MODULE_UPGRADE_FETCH_FAILED", "proget executable base64 decode failed").WithCause(err)
	}
	if err := verifySHA256Blob(exeBytes, "sha256:"+env.ExecutableSHA256); err != nil {
		return fetchedBundleArtifact{}, err
	}
	files := map[string][]byte{
		"manifest.json":    []byte(env.ManifestJSON),
		"schemas.json":     []byte(env.SchemasJSON),
		env.ExecutableName: exeBytes,
	}
	if env.BundleSig != "" {
		files[bundleSignature] = []byte(env.BundleSig)
	}
	if env.ConformanceJSON != "" {
		files[conformanceFile] = []byte(env.ConformanceJSON)
	}
	if env.ConformanceSig != "" {
		files[bundleConformanceSig] = []byte(env.ConformanceSig)
	}
	return assembleFetchedBundle(files, env.ExecutableName, loc.URL)
}

func fetchLocalBundleDir(dir, reference string) (fetchedBundleArtifact, error) {
	dirRoot, err := os.OpenRoot(dir)
	if err != nil {
		return fetchedBundleArtifact{}, clierror.New("SW_MODULE_UPGRADE_FETCH_FAILED", fmt.Sprintf("open %s", dir)).WithCause(err)
	}
	defer func() { _ = dirRoot.Close() }()
	manifestBytes, err := dirRoot.ReadFile("manifest.json")
	if err != nil {
		return fetchedBundleArtifact{}, clierror.New("SW_MODULE_UPGRADE_FETCH_FAILED", fmt.Sprintf("read %s/manifest.json", dir)).WithCause(err)
	}
	schemasBytes, err := dirRoot.ReadFile("schemas.json")
	if err != nil {
		return fetchedBundleArtifact{}, clierror.New("SW_MODULE_UPGRADE_FETCH_FAILED", fmt.Sprintf("read %s/schemas.json", dir)).WithCause(err)
	}
	exeName := ""
	expectedSHA := ""
	signer := ""
	if instText, err := dirRoot.ReadFile("install.json"); err == nil {
		var inst bundleInstallRecord
		if err := json.Unmarshal(instText, &inst); err != nil {
			return fetchedBundleArtifact{}, clierror.New("SW_MODULE_UPGRADE_FETCH_FAILED", "invalid install.json").WithCause(err)
		}
		exeName = inst.Executable
		expectedSHA = inst.ExecutableSHA256
		signer = inst.Signer
	}
	if exeName == "" {
		exePath, err := bundleExecutable(dir)
		if err != nil {
			return fetchedBundleArtifact{}, err
		}
		exeName = filepath.Base(exePath)
	}
	if err := validateExecutableName(exeName); err != nil {
		return fetchedBundleArtifact{}, clierror.New("SW_MODULE_UPGRADE_FETCH_FAILED", fmt.Sprintf("invalid executable name %q in %s", exeName, dir)).WithCause(err)
	}
	exeBytes, err := dirRoot.ReadFile(exeName)
	if err != nil {
		return fetchedBundleArtifact{}, clierror.New("SW_MODULE_UPGRADE_FETCH_FAILED", fmt.Sprintf("read %s/%s", dir, exeName)).WithCause(err)
	}
	if expectedSHA != "" {
		if err := verifySHA256Blob(exeBytes, "sha256:"+expectedSHA); err != nil {
			return fetchedBundleArtifact{}, err
		}
	}
	files := map[string][]byte{
		"manifest.json": manifestBytes,
		"schemas.json":  schemasBytes,
		exeName:         exeBytes,
	}
	for _, opt := range []string{bundleSignature, conformanceFile, bundleConformanceSig} {
		if b, err := dirRoot.ReadFile(opt); err == nil {
			files[opt] = b
		}
	}
	artifact, err := assembleFetchedBundle(files, exeName, reference)
	if err != nil {
		return fetchedBundleArtifact{}, err
	}
	artifact.Signer = signer
	return artifact, nil
}

func assembleFetchedBundle(files map[string][]byte, exeHint, resolvedRef string) (fetchedBundleArtifact, error) {
	manifestBytes, ok := files["manifest.json"]
	if !ok {
		return fetchedBundleArtifact{}, clierror.New("SW_MODULE_UPGRADE_FETCH_FAILED", "bundle artifact missing manifest.json")
	}
	delete(files, "manifest.json")
	schemasBytes, ok := files["schemas.json"]
	if !ok {
		return fetchedBundleArtifact{}, clierror.New("SW_MODULE_UPGRADE_FETCH_FAILED", "bundle artifact missing schemas.json")
	}
	delete(files, "schemas.json")

	bundleSig := files[bundleSignature]
	delete(files, bundleSignature)
	confJSON := files[conformanceFile]
	delete(files, conformanceFile)
	confSig := files[bundleConformanceSig]
	delete(files, bundleConformanceSig)
	delete(files, "install.json")

	exeName := exeHint
	var exeBytes []byte
	if exeName != "" {
		exeBytes, ok = files[exeName]
		if !ok {
			return fetchedBundleArtifact{}, clierror.New("SW_MODULE_UPGRADE_FETCH_FAILED", fmt.Sprintf("bundle artifact missing executable %s", exeName))
		}
	} else {
		for k, v := range files {
			exeName = k
			exeBytes = v
			break
		}
		if exeName == "" {
			return fetchedBundleArtifact{}, clierror.New("SW_MODULE_UPGRADE_FETCH_FAILED", "bundle artifact contains no executable")
		}
	}
	if exeName == "" || strings.ContainsAny(exeName, `/\`) || exeName == "." || exeName == ".." {
		return fetchedBundleArtifact{}, clierror.New("SW_MODULE_UPGRADE_FETCH_FAILED", fmt.Sprintf("invalid executable name %q", exeName))
	}

	sum := sha256.Sum256(exeBytes)
	exeSHA := hex.EncodeToString(sum[:])

	var manifest struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		return fetchedBundleArtifact{}, clierror.New("SW_MODULE_UPGRADE_FETCH_FAILED", "manifest.json is invalid").WithCause(err)
	}
	if manifest.Version == "" {
		manifest.Version = "0.0.0"
	}

	return fetchedBundleArtifact{
		ManifestJSON:      manifestBytes,
		SchemasJSON:       schemasBytes,
		ExecutableName:    exeName,
		ExecutableBytes:   exeBytes,
		ExecutableSHA256:  exeSHA,
		BundleSig:         bundleSig,
		ConformanceJSON:   confJSON,
		ConformanceSig:    confSig,
		Version:           manifest.Version,
		ResolvedReference: resolvedRef,
	}, nil
}

func fetchMirrorIndex(ctx context.Context, baseURL string) (mirrorIndex, error) {
	indexURL := strings.TrimRight(baseURL, "/") + "/index.json"
	body, err := fetchHTTPBytes(ctx, indexURL, "")
	if err != nil {
		return mirrorIndex{}, err
	}
	var index mirrorIndex
	if err := json.Unmarshal(body, &index); err != nil {
		return mirrorIndex{}, clierror.New("SW_MODULE_UPGRADE_FETCH_FAILED", fmt.Sprintf("decode %s", indexURL)).WithCause(err)
	}
	return index, nil
}

func fetchOCICatalog(ctx context.Context, base string) ([]string, error) {
	body, err := fetchHTTPBytes(ctx, base+"/v2/_catalog", "")
	if err != nil {
		return nil, err
	}
	var catalog struct {
		Repositories []string `json:"repositories"`
	}
	if err := json.Unmarshal(body, &catalog); err != nil {
		return nil, clierror.New("SW_MODULE_UPGRADE_FETCH_FAILED", "decode OCI _catalog").WithCause(err)
	}
	sort.Strings(catalog.Repositories)
	return catalog.Repositories, nil
}

func fetchOCITags(ctx context.Context, base, repo string) ([]string, error) {
	body, err := fetchHTTPBytes(ctx, fmt.Sprintf("%s/v2/%s/tags/list", base, repo), "")
	if err != nil {
		return nil, err
	}
	var tagList struct {
		Tags []string `json:"tags"`
	}
	if err := json.Unmarshal(body, &tagList); err != nil {
		return nil, clierror.New("SW_MODULE_UPGRADE_FETCH_FAILED", "decode OCI tags/list").WithCause(err)
	}
	return tagList.Tags, nil
}

func fetchHTTPBytes(ctx context.Context, rawURL, accept string) ([]byte, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") {
		return nil, clierror.New("SW_MODULE_UPGRADE_FETCH_FAILED", fmt.Sprintf("invalid registry URL %q", rawURL))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), http.NoBody)
	if err != nil {
		return nil, clierror.New("SW_MODULE_UPGRADE_FETCH_FAILED", fmt.Sprintf("build request for %s", rawURL)).WithCause(err)
	}
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	resp, err := bundleRegistryHTTPClient.Do(req) // #nosec G107 -- registry URL comes from validated forge.yaml or registry index.
	if err != nil {
		return nil, clierror.New("SW_MODULE_UPGRADE_FETCH_FAILED", fmt.Sprintf("GET %s failed", rawURL)).WithCause(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, clierror.New("SW_MODULE_UPGRADE_FETCH_FAILED", fmt.Sprintf("GET %s: HTTP %d", rawURL, resp.StatusCode))
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxRegistryPayload+1))
	if err != nil {
		return nil, clierror.New("SW_MODULE_UPGRADE_FETCH_FAILED", fmt.Sprintf("read %s", rawURL)).WithCause(err)
	}
	if len(data) > maxRegistryPayload {
		return nil, clierror.New("SW_MODULE_UPGRADE_FETCH_FAILED", fmt.Sprintf("response from %s exceeds %d bytes", rawURL, maxRegistryPayload))
	}
	return data, nil
}

func verifySHA256Blob(data []byte, expected string) error {
	want := strings.TrimPrefix(expected, "sha256:")
	sum := sha256.Sum256(data)
	actual := hex.EncodeToString(sum[:])
	if !strings.EqualFold(actual, want) {
		return clierror.New("SW_MODULE_UPGRADE_DIGEST_MISMATCH", fmt.Sprintf("digest mismatch: expected sha256:%s, got sha256:%s", want, actual))
	}
	return nil
}

func parseOCIReference(registryURL, reference string) (base, repo, tagOrDigest string) {
	base = strings.TrimSuffix(strings.TrimRight(registryURL, "/"), "/v2")
	withoutHost := reference
	if host, rest, ok := strings.Cut(reference, "/"); ok {
		if strings.ContainsAny(host, ".:") || host == "localhost" {
			withoutHost = rest
		}
	}
	if r, digest, ok := strings.Cut(withoutHost, "@"); ok {
		return base, r, digest
	}
	if idx := strings.LastIndex(withoutHost, ":"); idx > strings.LastIndex(withoutHost, "/") && idx > 0 {
		return base, withoutHost[:idx], withoutHost[idx+1:]
	}
	return base, withoutHost, "latest"
}

func resolveRelativeURL(baseStr, refStr string) (string, error) {
	baseURL, err := url.Parse(baseStr)
	if err != nil {
		return "", err
	}
	refURL, err := url.Parse(refStr)
	if err != nil {
		return "", err
	}
	return baseURL.ResolveReference(refURL).String(), nil
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func isDir(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

func compareSemver(a, b string) int {
	pa, okA := parseSemverParts(a)
	pb, okB := parseSemverParts(b)
	if okA && okB {
		for i := range 3 {
			if pa[i] != pb[i] {
				if pa[i] < pb[i] {
					return -1
				}
				return 1
			}
		}
		return 0
	}
	return strings.Compare(a, b)
}

func parseSemverParts(v string) ([3]int, bool) {
	var parts [3]int
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if core, _, ok := strings.Cut(v, "-"); ok {
		v = core
	}
	segments := strings.Split(v, ".")
	if len(segments) != 3 {
		return parts, false
	}
	for i := range 3 {
		n, err := strconv.Atoi(segments[i])
		if err != nil || n < 0 {
			return parts, false
		}
		parts[i] = n
	}
	return parts, true
}
