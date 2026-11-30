package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"runtime"
	"slices"
	"text/tabwriter"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/role"
	"github.com/spf13/cobra"
)

// ConfigResolver resolves configuration with provenance; tests inject one.
type ConfigResolver func(config.Options) (config.Resolved, error)

// newConfigCommand groups the read-only discovery commands. They skip the
// shared configuration load so validate can report an invalid file instead of
// failing before it runs, and none of them touches a provider, a guest or the
// network: every answer comes from the embedded defaults, the configuration
// files and the environment of this process.
func newConfigCommand(options *globalOptions, resolve ConfigResolver) *cobra.Command {
	if resolve == nil {
		resolve = config.Resolve
	}
	command := &cobra.Command{
		Use:         "config",
		Short:       "Inspect, explain and validate Somewhere configuration without touching machines",
		Args:        cobra.NoArgs,
		Annotations: map[string]string{skipConfigAnnotation: "true"},
	}
	resolveOptions := func() config.Options {
		return config.Options{ExplicitPath: options.configPath, Guest: role.Current() == role.Guest}
	}
	command.AddCommand(newConfigShow(options, resolve, resolveOptions), newConfigExplain(options, resolve, resolveOptions),
		newConfigValidate(options, resolve, resolveOptions), newConfigSchema())
	return command
}

// configShowReport is the structured form of forge config show.
type configShowReport struct {
	Files    []string         `json:"files" yaml:"files"`
	Settings []config.Setting `json:"settings" yaml:"settings"`
}

func newConfigShow(options *globalOptions, resolve ConfigResolver, resolveOptions func() config.Options) *cobra.Command {
	return &cobra.Command{
		Use:         "show",
		Short:       "Show every resolved setting and the layer that set it",
		Long:        "Shows each setting's effective value and source: the embedded default, a configuration file, a SOMEWHERE_* variable, or a value Somewhere derived. Sensitive values are reported as set or unset, never printed.",
		Args:        cobra.NoArgs,
		Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			resolved, err := resolve(resolveOptions())
			if err != nil {
				return err
			}
			report := configShowReport{Files: resolved.Files, Settings: config.Describe(resolved)}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, report)
			}
			out := cmd.OutOrStdout()
			_, _ = fmt.Fprintf(out, "files: %s\n", listOrNone(report.Files))
			writer := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
			_, _ = fmt.Fprintln(writer, "KEY\tVALUE\tSOURCE")
			for _, setting := range report.Settings {
				_, _ = fmt.Fprintf(writer, "%s\t%s\t%s\n", setting.Key, setting.Display(), setting.Source)
			}
			return writer.Flush()
		},
	}
}

func newConfigExplain(options *globalOptions, resolve ConfigResolver, resolveOptions func() config.Options) *cobra.Command {
	return &cobra.Command{
		Use:         "explain <key>",
		Short:       "Explain one setting: meaning, value, source, override and when a change applies",
		Args:        cobra.ExactArgs(1),
		Annotations: map[string]string{skipConfigAnnotation: "true"},
		ValidArgsFunction: func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
			return config.Keys(), cobra.ShellCompDirectiveNoFileComp
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			resolved, err := resolve(resolveOptions())
			if err != nil {
				return err
			}
			setting, err := config.Explain(resolved, args[0])
			if err != nil {
				return err
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, setting)
			}
			return renderExplain(cmd.OutOrStdout(), setting)
		},
	}
}

func renderExplain(out io.Writer, setting config.Setting) error {
	writer := tabwriter.NewWriter(out, 0, 4, 1, ' ', 0)
	_, _ = fmt.Fprintf(writer, "%s:\t%s\n", setting.Key, setting.Display())
	_, _ = fmt.Fprintf(writer, "type:\t%s\n", setting.Kind)
	_, _ = fmt.Fprintf(writer, "source:\t%s\n", setting.Source)
	_, _ = fmt.Fprintf(writer, "default:\t%s\n", setting.Default)
	override := "none"
	if setting.Env != "" {
		override = setting.Env
	}
	_, _ = fmt.Fprintf(writer, "override:\t%s\n", override)
	_, _ = fmt.Fprintf(writer, "scope:\t%s\n", setting.Scope)
	_, _ = fmt.Fprintf(writer, "applies:\t%s\n", setting.Applies)
	if setting.Sensitive {
		_, _ = fmt.Fprintln(writer, "sensitive:\tyes; the value is never printed")
	}
	if err := writer.Flush(); err != nil {
		return err
	}
	_, err := fmt.Fprintf(out, "\n%s\n", setting.Description)
	return err
}

// configValidation is the structured form of forge config validate. Unknown lists the
// keys another build wrote that this build skipped; the rest is still valid.
type configValidation struct {
	Valid    bool                `json:"valid" yaml:"valid"`
	Files    []string            `json:"files" yaml:"files"`
	Unknown  []config.SkippedKey `json:"unknown" yaml:"unknown"`
	Warnings []string            `json:"warnings,omitempty" yaml:"warnings,omitempty"`
	Error    string              `json:"error,omitempty" yaml:"error,omitempty"`
}

const (
	runtimeDefaultSocket         = "/run/sw-machined/api.sock"
	runtimeProtocolHeader        = "X-Sw-Runtime-Protocol"
	runtimeProtocolVersion       = "1"
	runtimeDiskGenerationCap     = "complete-disk-generations"
	runtimeMaxProbeResponseBytes = 8 << 20
)

// probeRuntimeDiskGenerationIDs queries the local host runtime over its Unix socket
// using only net/http, avoiding a dependency on internal/machined in the thin CLI.
func probeRuntimeDiskGenerationIDs(ctx context.Context, socket string) ([]string, error) {
	if socket == "" {
		socket = runtimeDefaultSocket
	}
	client := &http.Client{
		Timeout:       5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "unix", socket)
		}},
	}
	defer client.CloseIdleConnections()
	getJSON := func(endpoint string, target any) error {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://forge"+endpoint, nil)
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(runtimeProtocolHeader, runtimeProtocolVersion)
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.Header.Get(runtimeProtocolHeader) != runtimeProtocolVersion || resp.StatusCode != http.StatusOK {
			return errors.New("unexpected runtime response")
		}
		limited := &io.LimitedReader{R: resp.Body, N: runtimeMaxProbeResponseBytes + 1}
		if err := json.NewDecoder(limited).Decode(target); err != nil {
			return err
		}
		if limited.N == 0 {
			return errors.New("runtime response exceeds message limit")
		}
		return nil
	}
	var status struct {
		Capabilities []string `json:"capabilities"`
	}
	if err := getJSON("/v1/status", &status); err != nil {
		return nil, err
	}
	if !slices.Contains(status.Capabilities, runtimeDiskGenerationCap) {
		return nil, errors.New("runtime lacks disk generation capability")
	}
	var generations []struct {
		ID string `json:"id"`
	}
	if err := getJSON("/v1/disk-generations", &generations); err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(generations))
	for _, g := range generations {
		ids = append(ids, g.ID)
	}
	return ids, nil
}

// unknownGenerationWarnings names each configured imported generation that a
// reachable local runtime has no record of. Without a runtime on this host,
// such as on a Mac or before setup, validate stays offline and says nothing.
func unknownGenerationWarnings(ctx context.Context, cfg config.Config) []string {
	if runtime.GOOS != "linux" || len(cfg.Firecracker.ImportedBaseGenerations) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	generations, err := probeRuntimeDiskGenerationIDs(ctx, cfg.Firecracker.Socket)
	if err != nil {
		return nil
	}
	var warnings []string
	for _, id := range cfg.Firecracker.ImportedBaseGenerations {
		if !slices.Contains(generations, id) {
			warnings = append(warnings, "firecracker.imported_base_generations names generation "+id+", which the host runtime does not know; clones from it will fail")
		}
	}
	return warnings
}

func newConfigValidate(options *globalOptions, resolve ConfigResolver, resolveOptions func() config.Options) *cobra.Command {
	return &cobra.Command{
		Use:         "validate",
		Aliases:     []string{"check"},
		Short:       "Check that the configuration files and environment resolve to a valid configuration",
		Long:        "Resolves the configuration exactly as other commands would and reports the first problem, and every key another Somewhere build wrote that this one skips (SW_CONFIG_KEY_UNKNOWN, naming the build that wrote it and the build needed). It needs no provider, credentials or running machine, so it can run anywhere the files are. On a Linux host whose runtime answers, it also warns about configured imported generations that the runtime does not know.",
		Args:        cobra.NoArgs,
		Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			resolved, err := resolve(resolveOptions())
			report := configValidation{Valid: err == nil, Files: resolved.Files, Unknown: resolved.Unknown}
			if report.Files == nil {
				report.Files = []string{}
			}
			if report.Unknown == nil {
				report.Unknown = []config.SkippedKey{}
			}
			if err != nil {
				report.Error = err.Error()
			} else {
				report.Warnings = unknownGenerationWarnings(cmd.Context(), resolved.Config)
			}
			if structured(options.format) {
				if encodeErr := output.Encode(cmd.OutOrStdout(), options.format, report); encodeErr != nil {
					return encodeErr
				}
				return err
			}
			if err != nil {
				return err
			}
			for _, skipped := range report.Unknown {
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "sw: %v\n", skipped.Err())
			}
			for _, warning := range report.Warnings {
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "sw: warning: %s\n", warning)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "configuration valid (files: %s)\n", listOrNone(report.Files))
			return err
		},
	}
}

func newConfigSchema() *cobra.Command {
	return &cobra.Command{
		Use:         "schema",
		Short:       "Print the JSON Schema of the configuration file bundled with this build",
		Long:        "Prints the schema generated from this build's own setting definitions, always as JSON and without a network request. Editors can validate config.toml against it; the schema's defaults are annotations, the resolver applies the real ones.",
		Args:        cobra.NoArgs,
		Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			schema, err := config.Schema()
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "%s\n", schema)
			return err
		},
	}
}
