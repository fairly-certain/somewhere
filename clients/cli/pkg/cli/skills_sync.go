package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/skills"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/skills/generate"
)

const (
	maxRegistrySyncPages    = 256
	maxRegistrySyncAttempts = 4
)

func newSkillsSync(options *globalOptions, daemon daemonPaths) *cobra.Command {
	registryJSON, dir, home := "", "", ""
	command := &cobra.Command{
		Use:   "sync",
		Short: "Synchronize Agent Skills from the active Context's live registry (including installed bundles)",
		Long: "Reads the active Context's registry from swd (/v1/views/registry?context=<ctx>) or from " +
			"--registry-json (- for stdin), groups dynamic bundle capabilities into <bundle>-pack/SKILL.md, " +
			"and writes or installs synchronized SKILL.md files without requiring a CLI rebuild.",
		Args:        cobra.NoArgs,
		Annotations: map[string]string{skipConfigAnnotation: "true", optionalConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			reg, err := loadRegistryForSync(cmd, options, daemon, registryJSON)
			if err != nil {
				return err
			}
			files, err := generate.FilesWithOptions(reg, generate.FilesOptions{AllowDynamicGroups: true})
			if err != nil {
				return clierror.New("SW_SKILLS_SYNC", err.Error())
			}
			set, err := generate.Load(files)
			if err != nil {
				return clierror.New("SW_SKILLS_SYNC", "generated skills could not be loaded").WithCause(err)
			}
			if dir != "" {
				entries, syncErr := skills.SyncDir(dir, set)
				if encodedData(options.format) {
					if err := output.Encode(cmd.OutOrStdout(), options.format, map[string]any{
						"generation": reg.Generation,
						"files":      len(files),
						"dir":        dir,
						"entries":    entries,
					}); err != nil {
						return err
					}
				} else {
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%d synced skill file(s) from registry Generation %d written to %s\n", len(files), reg.Generation, dir)
				}
				if syncErr != nil {
					return clierror.New("SW_SKILLS_SYNC", "some synced skills could not be written to "+dir).WithCause(syncErr)
				}
				return nil
			}
			resolvedHome, err := homeOrCurrent(home)
			if err != nil {
				return err
			}
			entries, installErr := skills.Install(resolvedHome, set)
			if encodedData(options.format) {
				if err := output.Encode(cmd.OutOrStdout(), options.format, entries); err != nil {
					return err
				}
			} else {
				renderSkillEntries(cmd, options.format, entries)
			}
			if installErr != nil {
				return clierror.New("SW_SKILLS_SYNC_FAILED", "some synced skills were not installed").WithCause(installErr)
			}
			return nil
		},
	}
	command.Flags().StringVar(&registryJSON, "registry-json", "", "Path to a registry or /v1/views/registry JSON file (- for stdin); when omitted, reads from swd")
	command.Flags().StringVar(&dir, "dir", "", "Write generated skills directly to this directory instead of installing into --home")
	command.Flags().StringVar(&home, "home", "", "Home directory to install synced skills into (default: the current user's home)")
	return command
}

type registryViewPage struct {
	Registry         int64             `json:"registry"`
	Generation       int64             `json:"generation"`
	Cursor           string            `json:"cursor"`
	Rows             []json.RawMessage `json:"rows"`
	OperationIntents []json.RawMessage `json:"operation_intents"`
	Scope            struct {
		Registries []struct {
			Registry int64 `json:"registry"`
		} `json:"registries"`
	} `json:"scope"`
	Omissions *struct {
		Continuation string `json:"continuation"`
	} `json:"omissions"`
}

func (p registryViewPage) effectiveGeneration() int64 {
	if p.Registry != 0 {
		return p.Registry
	}
	if p.Generation != 0 {
		return p.Generation
	}
	if len(p.Scope.Registries) > 0 && p.Scope.Registries[0].Registry != 0 {
		return p.Scope.Registries[0].Registry
	}
	base := cursorSnapshotBase(p.Cursor)
	if idx := strings.LastIndex(base, ":"); idx >= 0 && idx+1 < len(base) {
		if seq, err := strconv.ParseInt(base[idx+1:], 10, 64); err == nil && seq > 0 {
			return seq
		}
	}
	return 0
}

func cursorSnapshotBase(cursor string) string {
	cursor = strings.TrimSpace(cursor)
	if idx := strings.IndexByte(cursor, '#'); idx >= 0 {
		return cursor[:idx]
	}
	return cursor
}

func loadRegistryForSync(cmd *cobra.Command, options *globalOptions, daemon daemonPaths, registryJSON string) (generate.Registry, error) {
	if registryJSON != "" {
		in := cmd.InOrStdin()
		if registryJSON != "-" {
			file, err := os.Open(registryJSON) // #nosec G304 -- the registry file the caller names.
			if err != nil {
				return generate.Registry{}, clierror.New("SW_SKILLS_REGISTRY", "the registry file cannot be read").WithCause(err)
			}
			defer func() { _ = file.Close() }()
			in = file
		}
		reg, err := generate.ParseRegistryView(in)
		if err != nil {
			return generate.Registry{}, clierror.New("SW_SKILLS_REGISTRY", err.Error())
		}
		return reg, nil
	}

	if daemon.options == nil {
		daemon.options = options
	}
	// Use openAtDir(cmd, "") because skills sync's --dir flag is the skill output directory,
	// not a project working directory for context resolution.
	access, err := daemon.openAtDir(cmd, "")
	if err != nil {
		return generate.Registry{}, err
	}
	return fetchRegistryViewPages(cmd, access)
}

func fetchRegistryViewPages(cmd *cobra.Command, access daemonAccess) (generate.Registry, error) {
	for attempt := 0; attempt < maxRegistrySyncAttempts; attempt++ {
		continuation := ""
		seenContinuations := map[string]struct{}{}
		firstGen := int64(0)
		firstCursor := ""
		var allRows []json.RawMessage
		var allIntents []json.RawMessage
		drifted := false

		for pageIdx := 0; ; pageIdx++ {
			if pageIdx >= maxRegistrySyncPages {
				return generate.Registry{}, clierror.New(
					"SW_SKILLS_REGISTRY",
					fmt.Sprintf("registry view pagination exceeded %d pages", maxRegistrySyncPages),
				)
			}
			query := url.Values{"rows": {"1000"}, "bytes": {"4194304"}}
			if resolved := strings.TrimSpace(access.contextName); resolved != "" {
				query.Set("context", resolved)
			}
			if continuation != "" {
				query.Set("cursor", continuation)
			}
			var raw json.RawMessage
			if _, err := access.client.do(cmd.Context(), http.MethodGet, "/v1/views/registry?"+query.Encode(), nil, &raw); err != nil {
				return generate.Registry{}, refusedAt(err)
			}
			var page registryViewPage
			if err := json.Unmarshal(raw, &page); err != nil {
				return generate.Registry{}, clierror.New("SW_SKILLS_REGISTRY", "the registry view response could not be decoded").WithCause(err)
			}
			pageGen := page.effectiveGeneration()
			pageCursor := cursorSnapshotBase(page.Cursor)
			if pageIdx == 0 {
				firstGen = pageGen
				firstCursor = pageCursor
			} else if (firstGen != 0 && pageGen != 0 && pageGen != firstGen) ||
				(firstCursor != "" && pageCursor != "" && pageCursor != firstCursor) {
				drifted = true
				break
			}
			allRows = append(allRows, page.Rows...)
			if len(allIntents) == 0 && len(page.OperationIntents) > 0 {
				allIntents = append(allIntents, page.OperationIntents...)
			}
			next := ""
			if page.Omissions != nil {
				next = strings.TrimSpace(page.Omissions.Continuation)
			}
			if next == "" {
				break
			}
			if _, seen := seenContinuations[next]; seen || next == continuation {
				return generate.Registry{}, clierror.New(
					"SW_SKILLS_REGISTRY",
					fmt.Sprintf("registry view pagination did not advance (repeated continuation %q)", next),
				)
			}
			seenContinuations[next] = struct{}{}
			continuation = next
		}
		if drifted {
			continue
		}
		merged, err := json.Marshal(struct {
			Registry         int64             `json:"registry"`
			Rows             []json.RawMessage `json:"rows"`
			OperationIntents []json.RawMessage `json:"operation_intents,omitempty"`
		}{
			Registry:         firstGen,
			Rows:             allRows,
			OperationIntents: allIntents,
		})
		if err != nil {
			return generate.Registry{}, clierror.New("SW_SKILLS_REGISTRY", "could not encode merged registry view").WithCause(err)
		}
		reg, err := generate.ParseRegistryView(bytes.NewReader(merged))
		if err != nil {
			return generate.Registry{}, clierror.New("SW_SKILLS_REGISTRY", err.Error())
		}
		return reg, nil
	}
	return generate.Registry{}, clierror.New(
		"SW_SKILLS_REGISTRY",
		fmt.Sprintf("registry view changed generation %d times during pagination; retry skills sync", maxRegistrySyncAttempts),
	)
}
