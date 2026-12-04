package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/skills"
	"github.com/spf13/cobra"
)

type agentSetupMCPChange struct {
	Client  string `json:"client" yaml:"client"`
	Path    string `json:"path" yaml:"path"`
	Action  string `json:"action" yaml:"action"`
	Profile string `json:"profile,omitempty" yaml:"profile,omitempty"`
}

type agentSetupResult struct {
	Home          string                `json:"home" yaml:"home"`
	DryRun        bool                  `json:"dry_run" yaml:"dry_run"`
	Uninstall     bool                  `json:"uninstall,omitempty" yaml:"uninstall,omitempty"`
	SkillsEnabled bool                  `json:"skills_enabled" yaml:"skills_enabled"`
	SkillsSummary string                `json:"skills_summary,omitempty" yaml:"skills_summary,omitempty"`
	Skills        []skills.Entry        `json:"skills,omitempty" yaml:"skills,omitempty"`
	MCPEnabled    bool                  `json:"mcp_enabled" yaml:"mcp_enabled"`
	MCPProfile    string                `json:"mcp_profile,omitempty" yaml:"mcp_profile,omitempty"`
	Binary        string                `json:"binary,omitempty" yaml:"binary,omitempty"`
	MCPClients    []agentSetupMCPChange `json:"mcp_clients,omitempty" yaml:"mcp_clients,omitempty"`
}

func newAgentSetup(options *globalOptions) *cobra.Command {
	var (
		withSkills = true
		withMCP    = false
		mcpProfile = "coding"
		clientsArg []string
		dryRun     = false
		uninstall  = false
		home       = ""
	)
	command := &cobra.Command{
		Use:   "setup",
		Short: "Configure global agent-friendly Somewhere awareness (Agent Skills + optional narrow MCP)",
		Long: "Sets up user-wide agent awareness so coding agents discover Somewhere with minimal context overhead.\n\n" +
			"By default, `sw agent setup` installs Somewhere's embedded Agent Skills into ~/.agents/skills and links " +
			"per-harness directories (~/.claude/skills, ~/.codex/skills, ~/.cursor/skills, ~/.config/opencode/skills, " +
			"~/.pi/agent/skills) that exist in your home. Skills cost ~600-800 tokens total across all 11 domains and " +
			"work in every agent harness.\n\n" +
			"Pass --mcp to also register Somewhere's MCP server (`somewhere mcp serve --profile coding`) for installed " +
			"harnesses (Claude Code, Codex, OpenCode, Cursor, pi, oh-my-pi). The default `coding` profile exposes only " +
			"the 10 workspace + View tools rather than the full ~100-tool ops catalog. Use --dry-run to preview changes " +
			"or --uninstall to remove Somewhere-managed skills and MCP entries without touching unrelated user config.",
		Args:        cobra.NoArgs,
		Annotations: map[string]string{skipConfigAnnotation: "true", optionalConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := validateAgentMCPProfile(mcpProfile); err != nil {
				return err
			}
			explicitClients, err := parseAgentClientFilter(clientsArg)
			if err != nil {
				return err
			}
			resolvedHome, err := homeOrCurrent(home)
			if err != nil {
				return err
			}
			binary := canonicalHostBinaryPath(resolvedHome)

			result := agentSetupResult{
				Home:          resolvedHome,
				DryRun:        dryRun,
				Uninstall:     uninstall,
				SkillsEnabled: withSkills,
				MCPEnabled:    withMCP,
			}
			if withMCP {
				result.MCPProfile = mcpProfile
				result.Binary = binary
			}

			if withSkills {
				set, err := loadEmbeddedSkills()
				if err != nil {
					return err
				}
				switch {
				case dryRun && uninstall:
					entries := skills.Status(resolvedHome, set)
					result.Skills = entries
					if skills.AnyInstalled(resolvedHome, set) {
						result.SkillsSummary = fmt.Sprintf("would remove Somewhere-managed skills from ~/%s and per-agent symlinks", skills.CanonicalDir)
					} else {
						result.SkillsSummary = "no Somewhere-managed skills installed"
					}
				case dryRun:
					entries := skills.Status(resolvedHome, set)
					result.Skills = entries
					_, msg := skills.Summary(entries)
					result.SkillsSummary = "would ensure current: " + msg
				case uninstall:
					entries, uErr := skills.Uninstall(resolvedHome, set)
					result.Skills = entries
					if uErr != nil {
						return clierror.New("SW_AGENT_SETUP_FAILED", "failed to uninstall some skills").WithCause(uErr)
					}
					result.SkillsSummary = fmt.Sprintf("removed Somewhere-managed skills from ~/%s", skills.CanonicalDir)
				default:
					entries, iErr := skills.Install(resolvedHome, set)
					result.Skills = entries
					if iErr != nil {
						return clierror.New("SW_AGENT_SETUP_FAILED", "failed to install some skills").WithCause(iErr)
					}
					_, result.SkillsSummary = skills.Summary(entries)
				}
			}

			if withMCP || (uninstall && !cmd.Flags().Changed("mcp")) {
				// On --uninstall without an explicit --mcp=false, also clean up any Somewhere MCP
				// entries present in detected harnesses so uninstall is complete and predictable.
				mcpUninstall := uninstall
				if uninstall && cmd.Flags().Changed("mcp") && !withMCP {
					mcpUninstall = false
				}
				if withMCP || mcpUninstall {
					result.MCPEnabled = true
					changes, mcpErr := applyGlobalAgentMCP(resolvedHome, binary, mcpProfile, explicitClients, dryRun, mcpUninstall)
					if mcpErr != nil {
						return mcpErr
					}
					result.MCPClients = changes
				}
			}

			if encodedData(options.format) {
				return encodeOutput(cmd.OutOrStdout(), options.format, result)
			}
			if options.format == output.Quiet {
				return nil
			}
			return renderAgentSetupTable(cmd, result)
		},
	}

	command.Flags().BoolVar(&withSkills, "skills", true, "Install/refresh global Agent Skills in ~/.agents/skills and detected harness links")
	command.Flags().BoolVar(&withMCP, "mcp", false, "Register Somewhere MCP (`somewhere mcp serve --profile <profile>`) for installed harnesses")
	command.Flags().StringVar(&mcpProfile, "mcp-profile", "coding", "MCP profile to register when --mcp is set: coding (10 tools, recommended), ops, or all")
	command.Flags().StringSliceVar(&clientsArg, "clients", nil, "Limit MCP registration to specific harnesses (claude, codex, opencode, cursor, pi, omp); default auto-detects installed harnesses")
	command.Flags().BoolVar(&dryRun, "dry-run", false, "Preview changes without modifying skills or client configurations")
	command.Flags().BoolVar(&uninstall, "uninstall", false, "Remove Somewhere-managed global skills and MCP entries")
	command.Flags().StringVar(&home, "home", "", "Home directory to configure (default: the current user's home)")
	return command
}

func validateAgentMCPProfile(profile string) error {
	switch profile {
	case "coding", "ops", "all":
		return nil
	default:
		return clierror.New("SW_MCP_PROFILE_INVALID", fmt.Sprintf("unknown MCP profile %q; expected coding, ops, or all", profile))
	}
}

var supportedAgentMCPClients = []string{"claude", "codex", "opencode", "cursor", "pi", "omp"}

func parseAgentClientFilter(raw []string) (map[string]bool, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	allowed := make(map[string]bool, len(raw))
	for _, entry := range raw {
		for _, part := range strings.Split(entry, ",") {
			name := strings.ToLower(strings.TrimSpace(part))
			if name == "" {
				continue
			}
			if !slices.Contains(supportedAgentMCPClients, name) {
				return nil, clierror.New(
					"SW_AGENT_CLIENT_UNKNOWN",
					fmt.Sprintf("unknown agent client %q; supported clients: %s", name, strings.Join(supportedAgentMCPClients, ", ")),
				)
			}
			allowed[name] = true
		}
	}
	return allowed, nil
}

func renderAgentSetupTable(cmd *cobra.Command, result agentSetupResult) error {
	out := cmd.OutOrStdout()
	verb := "Configured"
	if result.Uninstall {
		verb = "Removed"
	}
	if result.DryRun {
		verb = "Dry-run"
	}
	_, _ = fmt.Fprintf(out, "%s global Somewhere agent awareness for %s\n", verb, result.Home)
	if result.SkillsEnabled {
		_, _ = fmt.Fprintf(out, "  Skills: %s\n", result.SkillsSummary)
	}
	if result.MCPEnabled {
		if len(result.MCPClients) == 0 {
			_, _ = fmt.Fprintln(out, "  MCP:    no matching agent client configs detected (pass --clients to create one)")
		} else {
			for _, change := range result.MCPClients {
				profileSuffix := ""
				if change.Profile != "" {
					profileSuffix = fmt.Sprintf(" (profile=%s)", change.Profile)
				}
				_, _ = fmt.Fprintf(out, "  MCP:    %-9s %-14s %s%s\n", change.Client, change.Action, change.Path, profileSuffix)
			}
		}
	}
	if !result.DryRun && !result.Uninstall && !result.MCPEnabled {
		_, _ = fmt.Fprintln(out, "Tip: pass --mcp to also register narrow coding MCP (`somewhere mcp serve --profile coding`).")
	}
	return nil
}

// isManagedSkillsPresent reports whether the user has opted into global skills in home.
func isManagedSkillsPresent(home string) (bool, []skills.Skill) {
	if home == "" {
		return false, nil
	}
	set, err := skills.Embedded()
	if err != nil || len(set) == 0 {
		return false, nil
	}
	return skills.AnyInstalled(home, set), set
}

// canonicalHostBinaryPath prefers ~/.local/bin/somewhere when it exists on disk, falling back
// to resolveHostForgeBinary so configs survive `sw update`.
func canonicalHostBinaryPath(home string) string {
	if home != "" {
		for _, name := range []string{"somewhere", "sw"} {
			candidate := filepath.Join(home, ".local", "bin", name)
			if info, err := os.Stat(candidate); err == nil && info.Mode().IsRegular() && info.Mode()&0o111 != 0 {
				return candidate
			}
		}
	}
	if resolved, err := resolveHostForgeBinary(home); err == nil && resolved != "" {
		return resolved
	}
	return "somewhere"
}
