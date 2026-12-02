package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
)

// Registry-driven commands (clients/cli/README.md, phase G1):
// Go forge reads CapabilityDescriptors (including optional CliHint) from forged's
// registry View, caches them and their content-addressed input schemas on disk per
// Context (`registry.json` for default, `registry-<ctx>.json` for named Contexts),
// and mounts Context-active extension capabilities under the Extensions help group.

const (
	dynamicCapabilityAnnotation = "forge.dynamic-capability"
	registryProbeTimeout        = 750 * time.Millisecond
	exitInteractionRequired     = 4
	exitOperationCancelled      = 130
)

// registryCache is the digest-keyed on-disk cache of the daemon's registry View
// and its content-addressed input schema documents.
type registryCache struct {
	Context string                          `json:"context,omitempty"`
	Cursor  string                          `json:"cursor"`
	Entries []contract.CapabilityDescriptor `json:"entries"`
	Schemas map[string]map[string]any       `json:"schemas"`
}

func defaultRegistryCachePath() string {
	return registryCachePathForContext("default")
}

// newViewCommand reads any daemon View by name (`forge view <name>`).
func newViewCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var (
		refresh  bool
		columns  []string
		viewArgs []string
	)
	command := &cobra.Command{
		Use:   "view <name>",
		Short: "Read any swd View by name",
		Long:  "Reads /v1/views/<name> from swd. Under -o json, yaml or jsonl prints the View document; under -o table prints an aligned table using --columns or auto-discovered scalar fields.",
		Args:  cobra.ExactArgs(1),
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
			streamsAnnotation:        "true",
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			query := url.Values{}
			for _, raw := range viewArgs {
				k, v, ok := strings.Cut(raw, "=")
				k = strings.TrimSpace(k)
				if !ok || k == "" {
					return printRefusal(cmd, options.format, clierror.New(
						"SW_USAGE",
						fmt.Sprintf("invalid --arg %q: expected name=value", raw),
					))
				}
				query.Add(k, v)
			}
			view, err := observeQuery(cmd, daemon, args[0], query, refresh)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			return printObserved(cmd, options.format, view, func(w io.Writer) error {
				cols := splitColumns(columns)
				if args[0] == viewProviders && len(cols) == 0 {
					return renderProvidersViewTable(w, view)
				}
				return renderViewRowsTable(w, options.noColor, view.Rows, cols)
			})
		},
	}
	command.Flags().BoolVar(&refresh, "refresh", false, "Ask swd to trigger the View's recurring read and wait for it")
	command.Flags().StringSliceVar(&columns, "columns", nil, "Row fields to show as table columns (comma-separated or repeated)")
	command.Flags().StringArrayVar(&viewArgs, "arg", nil, "Query argument for the View, as name=value (repeatable, e.g. --arg subject=network)")
	return command
}

func splitColumns(raw []string) []string {
	var out []string
	for _, item := range raw {
		for _, part := range strings.Split(item, ",") {
			trimmed := strings.TrimSpace(part)
			if trimmed != "" {
				out = append(out, trimmed)
			}
		}
	}
	return out
}

// mountRegistryCommands loads the Context-scoped registry View (falling back to the
// on-disk cache when forged is stopped) and attaches dynamic Cobra commands for every
// Context-active extension capability not handled by a static command.
func mountRegistryCommands(ctx context.Context, root *cobra.Command, options *globalOptions, daemon daemonPaths, cachePath string) {
	ctxName := strings.TrimSpace(daemon.contextName)
	if cachePath == "" {
		if ctxName == "" {
			cachePath = defaultRegistryCachePath()
		} else {
			cachePath = registryCachePathForContext(ctxName)
		}
	}
	cache := loadRegistryCacheForContext(ctx, root, daemon.socket, cachePath, ctxName)
	if len(cache.Entries) == 0 {
		return
	}
	mountRegistryEntries(root, options, daemon, cache.Entries, cache.Schemas)
}

func loadRegistryCache(ctx context.Context, root *cobra.Command, socket, cachePath string) registryCache {
	return loadRegistryCacheForContext(ctx, root, socket, cachePath, "")
}

func loadRegistryCacheForContext(ctx context.Context, root *cobra.Command, socket, cachePath, ctxName string) registryCache {
	targetCtx := strings.TrimSpace(ctxName)
	if targetCtx == "" {
		targetCtx = "default"
	}
	cache := readRegistryCache(cachePath)
	if cache.Schemas == nil {
		cache.Schemas = map[string]map[string]any{}
	}
	if cache.Context != "" && cache.Context != targetCtx {
		// Never reuse another Context's cached registry entries when an explicit
		// RegistryCachePath is shared across Contexts; retain content-addressed Schemas.
		cache.Cursor = ""
		cache.Entries = nil
	}
	if socket == "" {
		return cache
	}
	if _, err := os.Stat(socket); err != nil {
		return cache
	}

	probeCtx, cancel := context.WithTimeout(ctx, registryProbeTimeout)
	defer cancel()
	client := newDaemonClient(socket).withContext(ctxName)
	client.retry = 0

	// Fast path: check the registry View's cursor with a 1-row read first.
	// Untagged pre-R11 caches (cache.Context == "") always refresh online so a
	// stale untagged cache cannot mask another Context when cursors match.
	dirty := len(cache.Entries) == 0 || cache.Context != targetCtx
	if !dirty && cache.Cursor != "" {
		if liveCursor, ok := client.registryCursor(probeCtx); ok {
			if liveCursor != cache.Cursor {
				dirty = true
			}
		} else {
			dirty = true
		}
	}

	if dirty {
		read, err := client.view(probeCtx, "registry")
		if err != nil {
			return cache
		}
		entries := make([]contract.CapabilityDescriptor, 0, len(read.Rows))
		for _, raw := range read.Rows {
			var row contract.CapabilityDescriptor
			if json.Unmarshal(raw, &row) == nil && row.Capability != "" {
				entries = append(entries, row)
			}
		}
		cache.Context = targetCtx
		cache.Cursor = read.Cursor
		cache.Entries = entries
	}

	// Only fetch schemas for dynamic capabilities that will actually mount, concurrently.
	selected := selectHighestVersions(cache.Entries)
	var missingDigests []string
	seenDigest := map[string]bool{}
	for _, entry := range selected {
		if isSuppressedDynamicCapability(entry) {
			continue
		}
		path := deriveCommandPath(entry)
		if len(path) == 0 || hasStaticCommand(root, path) {
			continue
		}
		digest := entry.SchemaIn
		if digest == "" || seenDigest[digest] {
			continue
		}
		if _, ok := cache.Schemas[digest]; ok {
			continue
		}
		seenDigest[digest] = true
		missingDigests = append(missingDigests, digest)
	}
	if len(missingDigests) > 0 {
		type fetchedSchema struct {
			digest string
			schema map[string]any
		}
		results := make(chan fetchedSchema, len(missingDigests))
		sem := make(chan struct{}, 8)
		var wg sync.WaitGroup
		for _, digest := range missingDigests {
			wg.Add(1)
			go func(d string) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				doc, err := client.schema(probeCtx, d)
				if err != nil {
					return
				}
				if sum, err := kernel.DigestOf(doc.Schema); err != nil || doc.Digest != d || string(sum) != d {
					return
				}
				results <- fetchedSchema{digest: d, schema: doc.Schema}
			}(digest)
		}
		wg.Wait()
		close(results)
		for res := range results {
			cache.Schemas[res.digest] = res.schema
			dirty = true
		}
	}

	if dirty && cachePath != "" {
		cache.Context = targetCtx
		if data, err := json.Marshal(cache); err == nil {
			_ = atomicfile.Write(cachePath, append(data, '\n'), 0o600, 0o700)
		}
	}
	return cache
}

func readRegistryCache(path string) registryCache {
	if path == "" {
		return registryCache{}
	}
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return registryCache{}
	}
	var cache registryCache
	if err := json.Unmarshal(data, &cache); err != nil {
		return registryCache{}
	}
	return cache
}

// mountRegistryEntries attaches dynamic Cobra commands for Context-active entries
// that are not suppressed and do not collide with static commands on root.
func mountRegistryEntries(root *cobra.Command, options *globalOptions, daemon daemonPaths, entries []contract.CapabilityDescriptor, schemas map[string]map[string]any) {
	selected := selectHighestVersions(entries)
	sort.Slice(selected, func(i, j int) bool {
		return selected[i].Capability < selected[j].Capability
	})
	for _, entry := range selected {
		if isSuppressedDynamicCapability(entry) {
			continue
		}
		path := deriveCommandPath(entry)
		if len(path) == 0 || hasStaticCommand(root, path) {
			continue
		}
		parent := ensureCommandGroup(root, path[:len(path)-1])
		if parent == nil {
			continue
		}
		leafName := path[len(path)-1]
		if existing := findDirectChild(parent, leafName); existing != nil {
			continue
		}
		schema := schemas[entry.SchemaIn]
		cmd := buildDynamicCommand(leafName, entry, schema, options, daemon)
		if parent == root && root.ContainsGroup(groupExtensions) {
			cmd.GroupID = groupExtensions
		}
		parent.AddCommand(cmd)
	}
}

// selectHighestVersions keeps only the highest version of each capability base
// (e.g. widget.deploy.v2 wins over widget.deploy.v1).
func selectHighestVersions(entries []contract.CapabilityDescriptor) []contract.CapabilityDescriptor {
	type picked struct {
		entry   contract.CapabilityDescriptor
		version int
	}
	best := make(map[string]picked, len(entries))
	for _, entry := range entries {
		if entry.Capability == "" {
			continue
		}
		base, ver := splitCapabilityVersion(entry.Capability)
		prev, ok := best[base]
		if !ok || ver > prev.version || (ver == prev.version && entry.Capability > prev.entry.Capability) {
			best[base] = picked{entry: entry, version: ver}
		}
	}
	out := make([]contract.CapabilityDescriptor, 0, len(best))
	for _, p := range best {
		out = append(out, p.entry)
	}
	return out
}

func splitCapabilityVersion(name string) (string, int) {
	idx := strings.LastIndex(name, ".v")
	if idx <= 0 || idx+2 >= len(name) {
		return name, 0
	}
	ver, err := strconv.Atoi(name[idx+2:])
	if err != nil || ver < 0 {
		return name, 0
	}
	return name[:idx], ver
}

// deriveCommandPath computes the subcommand path from CliHint.Path when present,
// otherwise strips trailing .vN, drops a leading kernel., and splits on '.'.
func deriveCommandPath(entry contract.CapabilityDescriptor) []string {
	if entry.Cli != nil && entry.Cli.Path != nil && len(*entry.Cli.Path) > 0 {
		out := make([]string, 0, len(*entry.Cli.Path))
		for _, seg := range *entry.Cli.Path {
			cleaned := strings.TrimSpace(seg)
			if cleaned != "" {
				out = append(out, cleaned)
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	base, _ := splitCapabilityVersion(entry.Capability)
	base = strings.TrimPrefix(base, "kernel.")
	raw := strings.Split(base, ".")
	out := make([]string, 0, len(raw))
	for _, seg := range raw {
		seg = strings.ReplaceAll(strings.TrimSpace(seg), "_", "-")
		if seg != "" {
			out = append(out, seg)
		}
	}
	return out
}

func findDirectChild(parent *cobra.Command, name string) *cobra.Command {
	for _, child := range parent.Commands() {
		if child.Name() == name || slices.Contains(child.Aliases, name) {
			return child
		}
	}
	return nil
}

// hasStaticCommand reports whether path already resolves to an existing command on root.
func hasStaticCommand(root *cobra.Command, path []string) bool {
	curr := root
	for _, seg := range path {
		next := findDirectChild(curr, seg)
		if next == nil {
			return false
		}
		curr = next
	}
	return curr != root
}

const dynamicGroupAnnotation = "forge.dynamic_group"

// ensureCommandGroup walks or creates intermediate group commands on root.
// New top-level groups are placed under the Extensions help group.
func ensureCommandGroup(root *cobra.Command, path []string) *cobra.Command {
	curr := root
	for _, seg := range path {
		next := findDirectChild(curr, seg)
		if next == nil {
			next = &cobra.Command{
				Use:   seg,
				Short: "Commands for " + seg,
				Args:  cobra.NoArgs,
				Annotations: map[string]string{
					skipConfigAnnotation:     "true",
					optionalConfigAnnotation: "true",
					dynamicGroupAnnotation:   "true",
				},
				RunE: func(cmd *cobra.Command, _ []string) error {
					return cmd.Help()
				},
			}
			if curr == root && root.ContainsGroup(groupExtensions) {
				next.GroupID = groupExtensions
			}
			curr.AddCommand(next)
		}
		curr = next
	}
	return curr
}

// unmountDynamicCommands removes all dynamically mounted registry commands and
// dynamic group shells from root so two-pass post-mount reconciliation can re-mount
// cleanly under a refined Context.
func unmountDynamicCommands(parent *cobra.Command) {
	if parent == nil {
		return
	}
	for _, child := range append([]*cobra.Command(nil), parent.Commands()...) {
		if child.Annotations[dynamicCapabilityAnnotation] != "" || child.Annotations[dynamicGroupAnnotation] == "true" {
			parent.RemoveCommand(child)
			continue
		}
		unmountDynamicCommands(child)
	}
}
