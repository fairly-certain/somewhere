package cli

import (
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/skills"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/skills/generate"
)

func newSkillsCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	command := &cobra.Command{
		Use:   "skills",
		Short: "List, lint, install, uninstall, and sync the agent skills shipped with Somewhere and active bundles",
		Long: "Skills are Agent Skills (SKILL.md) directories embedded in this binary or synchronized dynamically " +
			"from the running daemon's active Context registry. `install` writes embedded skills to ~/.agents/skills " +
			"and links ~/.claude/skills, ~/.codex/skills, ~/.cursor/skills, ~/.config/opencode/skills, and ~/.pi/agent/skills " +
			"when those harness directories exist in your home. `sync` reads /v1/views/registry?context=<ctx> " +
			"(or --registry-json) and writes synchronized SKILL.md files for active Plane-2 bundles without rebuilding the CLI.",
		Annotations: map[string]string{skipConfigAnnotation: "true"},
	}
	command.AddCommand(
		newSkillsList(options),
		newSkillsLint(options),
		newSkillsInstall(options),
		newSkillsUninstall(options),
		newSkillsStatus(options),
		newSkillsGenerate(),
		newSkillsSync(options, daemon),
	)
	return command
}

func loadEmbeddedSkills() ([]skills.Skill, error) {
	set, err := skills.Embedded()
	if err != nil {
		return nil, clierror.New("SW_SKILLS_EMBED_INVALID", "the embedded skills cannot be read").WithCause(err)
	}
	return set, nil
}

func newSkillsList(options *globalOptions) *cobra.Command {
	return &cobra.Command{
		Use: "list", Short: "List the embedded skills", Args: cobra.NoArgs,
		Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			set, err := loadEmbeddedSkills()
			if err != nil {
				return err
			}
			if encodedData(options.format) {
				type row struct {
					Name          string `json:"name" yaml:"name"`
					Description   string `json:"description" yaml:"description"`
					Compatibility string `json:"compatibility,omitempty" yaml:"compatibility,omitempty"`
					Files         int    `json:"files" yaml:"files"`
				}
				rows := make([]row, 0, len(set))
				for _, skill := range set {
					rows = append(rows, row{Name: skill.Name, Description: skill.Description, Compatibility: skill.Compatibility, Files: len(skill.Files)})
				}
				return encodeOutput(cmd.OutOrStdout(), options.format, rows)
			}
			if options.format == output.Quiet {
				for _, skill := range set {
					_, _ = fmt.Fprintln(cmd.OutOrStdout(), skill.Name)
				}
				return nil
			}
			writer := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
			_, _ = fmt.Fprintln(writer, "SKILL\tFILES\tDESCRIPTION")
			for _, skill := range set {
				_, _ = fmt.Fprintf(writer, "%s\t%d\t%s\n", skill.Name, len(skill.Files), skill.Description)
			}
			return writer.Flush()
		},
	}
}

func newSkillsLint(options *globalOptions) *cobra.Command {
	return &cobra.Command{
		Use: "lint", Short: "Validate skill frontmatter and every sw command the skills mention", Args: cobra.NoArgs,
		Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			set, err := loadEmbeddedSkills()
			if err != nil {
				return err
			}
			problems := LintSkills(set)
			if encodedData(options.format) {
				if err := encodeOutput(cmd.OutOrStdout(), options.format, problems); err != nil {
					return err
				}
			} else {
				for _, problem := range problems {
					_, _ = fmt.Fprintln(cmd.OutOrStdout(), problem.String())
				}
				if len(problems) == 0 && options.format != output.Quiet {
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%d skills valid; every sw command they mention exists\n", len(set))
				}
			}
			if len(problems) > 0 {
				return clierror.New("SW_SKILLS_LINT_FAILED", fmt.Sprintf("%d skill problem(s)", len(problems)))
			}
			return nil
		},
	}
}

func newSkillsInstall(options *globalOptions) *cobra.Command {
	home := ""
	command := &cobra.Command{
		Use: "install", Short: "Install the embedded skills into this home directory", Args: cobra.NoArgs,
		Long: "Writes ~/.agents/skills/<name> for every embedded skill and links ~/.claude/skills/<name> and " +
			"~/.codex/skills/<name> to it when those directories belong to this home. Run it on a host after " +
			"`sw update`; `sw machine sync-docs` runs it inside machines.",
		Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			set, err := loadEmbeddedSkills()
			if err != nil {
				return err
			}
			if home, err = homeOrCurrent(home); err != nil {
				return err
			}
			entries, installErr := skills.Install(home, set)
			if encodedData(options.format) {
				if err := encodeOutput(cmd.OutOrStdout(), options.format, entries); err != nil {
					return err
				}
			} else {
				renderSkillEntries(cmd, options.format, entries)
			}
			if installErr != nil {
				return clierror.New("SW_SKILLS_INSTALL_FAILED", "some skills were not installed").WithCause(installErr)
			}
			return nil
		},
	}
	command.Flags().StringVar(&home, "home", "", "Home directory to install into (default: the current user's home)")
	return command
}

func newSkillsUninstall(options *globalOptions) *cobra.Command {
	home := ""
	command := &cobra.Command{
		Use: "uninstall", Short: "Remove Somewhere's installed embedded skills from this home directory", Args: cobra.NoArgs,
		Long: "Removes Somewhere-managed skill directories under ~/.agents/skills and symlinks in per-agent " +
			"skills directories that point to them, leaving user-authored skills and real directories untouched.",
		Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			set, err := loadEmbeddedSkills()
			if err != nil {
				return err
			}
			if home, err = homeOrCurrent(home); err != nil {
				return err
			}
			entries, uninstallErr := skills.Uninstall(home, set)
			if encodedData(options.format) {
				if err := encodeOutput(cmd.OutOrStdout(), options.format, entries); err != nil {
					return err
				}
			} else {
				renderSkillEntries(cmd, options.format, entries)
			}
			if uninstallErr != nil {
				return clierror.New("SW_SKILLS_UNINSTALL_FAILED", "some skills could not be uninstalled").WithCause(uninstallErr)
			}
			return nil
		},
	}
	command.Flags().StringVar(&home, "home", "", "Home directory to uninstall from (default: the current user's home)")
	return command
}

func newSkillsStatus(options *globalOptions) *cobra.Command {
	home := ""
	command := &cobra.Command{
		Use: "status", Short: "Compare installed skills with the embedded copies", Args: cobra.NoArgs,
		Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			set, err := loadEmbeddedSkills()
			if err != nil {
				return err
			}
			if home, err = homeOrCurrent(home); err != nil {
				return err
			}
			entries := skills.Status(home, set)
			if encodedData(options.format) {
				if err := encodeOutput(cmd.OutOrStdout(), options.format, entries); err != nil {
					return err
				}
			} else {
				renderSkillEntries(cmd, options.format, entries)
			}
			if ok, _ := skills.Summary(entries); !ok {
				return clierror.New("SW_SKILLS_STALE", "installed skills differ from this Somewhere build; run sw skills install")
			}
			return nil
		},
	}
	command.Flags().StringVar(&home, "home", "", "Home directory to inspect (default: the current user's home)")
	return command
}

func newSkillsGenerate() *cobra.Command {
	dir, registry := "", ""
	command := &cobra.Command{
		Use: "generate --registry <file> --dir <skills-directory>", Short: "Write the Agent Skills from swd's registry", Args: cobra.NoArgs,
		Long: "Reads the registry swd --print-registry printed, every capability it registers with its Describe " +
			"text, and writes one skill per capability group into the directory, removing any skill directory it did " +
			"not write. --registry - reads it from standard input. The repository's embedded skills are this output: " +
			"`make skills` prints the Rust daemon's registry and regenerates them, and `make skills-check` " +
			"fails when they differ from it.",
		Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			in := cmd.InOrStdin()
			if registry != "-" {
				file, err := os.Open(registry) // #nosec G304 -- the registry file the person names.
				if err != nil {
					return clierror.New("SW_SKILLS_REGISTRY", "the registry cannot be read").WithCause(err)
				}
				defer func() { _ = file.Close() }()
				in = file
			}
			reg, err := generate.Parse(in)
			if err != nil {
				return clierror.New("SW_SKILLS_REGISTRY", err.Error())
			}
			files, err := generate.Files(reg)
			if err != nil {
				return clierror.New("SW_SKILLS_GENERATE", err.Error())
			}
			if err := generate.Write(dir, files); err != nil {
				return clierror.New("SW_SKILLS_GENERATE", "the skills cannot be written to "+dir).WithCause(err)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%d files from registry Generation %d written to %s\n", len(files), reg.Generation, dir)
			return nil
		},
	}
	command.Flags().StringVar(&registry, "registry", "", "The file swd --print-registry wrote, or - for standard input (required)")
	command.Flags().StringVar(&dir, "dir", "", "The skills directory to write, such as internal/assets/skills (required)")
	_ = command.MarkFlagRequired("registry")
	_ = command.MarkFlagRequired("dir")
	return command
}

// homeOrCurrent is the --home value, or the current user's home when unset.
func homeOrCurrent(home string) (string, error) {
	if home != "" {
		return home, nil
	}
	return os.UserHomeDir()
}

func renderSkillEntries(cmd *cobra.Command, format output.Format, entries []skills.Entry) {
	if format == output.Quiet {
		for _, entry := range entries {
			if entry.State != skills.StateCurrent {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), entry.Name)
			}
		}
		return
	}
	writer := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(writer, "SKILL\tSTATE\tLINKS\tPATH")
	for _, entry := range entries {
		_, _ = fmt.Fprintf(writer, "%s\t%s\t%s\t%s\n", entry.Name, entry.State, describeLinks(entry.Links), entry.Path)
	}
	_ = writer.Flush()
}

func describeLinks(links map[string]string) string {
	if len(links) == 0 {
		return "-"
	}
	parts := make([]string, 0, len(links))
	for _, key := range slices.Sorted(maps.Keys(links)) {
		label := strings.TrimSuffix(key, "/skills")
		label = strings.TrimPrefix(label, ".config/")
		label = strings.TrimSuffix(label, "/agent")
		parts = append(parts, label+"="+links[key])
	}
	return strings.Join(parts, " ")
}
