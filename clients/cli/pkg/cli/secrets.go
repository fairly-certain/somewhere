package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

type secretsStatus struct {
	Path    string   `json:"path" yaml:"path"`
	Exists  bool     `json:"exists" yaml:"exists"`
	Secure  bool     `json:"secure_permissions" yaml:"secure_permissions"`
	Mode    string   `json:"mode,omitempty" yaml:"mode,omitempty"`
	Names   []string `json:"names" yaml:"names"`
	Missing []string `json:"missing_recommended,omitempty" yaml:"missing_recommended,omitempty"`
}

type secretProviderHealth struct {
	ID          string `json:"id" yaml:"id"`
	Kind        string `json:"kind" yaml:"kind"`
	State       string `json:"state" yaml:"state"`
	Vault       string `json:"vault,omitempty" yaml:"vault,omitempty"`
	Detail      string `json:"detail,omitempty" yaml:"detail,omitempty"`
	Remediation string `json:"remediation,omitempty" yaml:"remediation,omitempty"`
}

type secretProvidersResult struct {
	Providers []secretProviderHealth `json:"providers" yaml:"providers"`
}

type secretBindingRow struct {
	ID       string   `json:"id" yaml:"id"`
	Name     string   `json:"name" yaml:"name"`
	Provider string   `json:"provider" yaml:"provider"`
	Item     string   `json:"item" yaml:"item"`
	Field    string   `json:"field,omitempty" yaml:"field,omitempty"`
	Kind     string   `json:"kind" yaml:"kind"`
	Policy   string   `json:"policy" yaml:"policy"`
	Context  string   `json:"context,omitempty" yaml:"context,omitempty"`
	Tags     []string `json:"tags,omitempty" yaml:"tags,omitempty"`
}

type secretBindingsResult struct {
	Bindings []secretBindingRow `json:"bindings" yaml:"bindings"`
}

type secretTestResult struct {
	Name        string `json:"name" yaml:"name"`
	OK          bool   `json:"ok" yaml:"ok"`
	Kind        string `json:"kind" yaml:"kind"`
	NonEmpty    bool   `json:"non_empty" yaml:"non_empty"`
	TTLSeconds  *int   `json:"ttl_seconds,omitempty" yaml:"ttl_seconds,omitempty"`
	HasUsername *bool  `json:"has_username,omitempty" yaml:"has_username,omitempty"`
}

type secretRunResult struct {
	OK           bool     `json:"ok" yaml:"ok"`
	ExitCode     int      `json:"exit_code" yaml:"exit_code"`
	Stdout       string   `json:"stdout" yaml:"stdout"`
	Stderr       string   `json:"stderr" yaml:"stderr"`
	Truncated    *bool    `json:"truncated,omitempty" yaml:"truncated,omitempty"`
	BindingsUsed []string `json:"bindings_used" yaml:"bindings_used"`
}

func newSecretsCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	command := &cobra.Command{Use: "secrets", Short: "Manage secret providers, named bindings, and host secrets through swd", Args: cobra.NoArgs}
	command.AddCommand(
		newSecretsProvidersCommand(options, daemon),
		newSecretsBindingsCommand(options, daemon),
		newSecretsBindCommand(options, daemon),
		newSecretsStoreCommand(options, daemon),
		newSecretsUnbindCommand(options, daemon),
		newSecretsTestCommand(options, daemon),
		newSecretsRunCommand(options, daemon),
		newSecretsOperation(options, daemon, "sync", "Extract exported secret assignments from zsh startup files", capability.SecretsSyncV1),
		newSecretsOperation(options, daemon, "check", "Check shared secrets names and file permissions", capability.SecretsCheckV1),
	)
	return command
}

func newSecretsStoreCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var provider, item, format, policy string
	var tags []string
	var fromStdin bool
	cmd := &cobra.Command{
		Use:         "store <name>",
		Short:       "Interactively store a secret in your keyring/provider and bind it by name",
		Args:        cobra.ExactArgs(1),
		Annotations: map[string]string{skipConfigAnnotation: "true", optionalConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, args []string) error {
			payload := map[string]any{
				"name": strings.TrimSpace(args[0]),
			}
			if provider != "" {
				payload["provider"] = strings.TrimSpace(provider)
			}
			if item != "" {
				payload["item"] = strings.TrimSpace(item)
			}
			if format != "" {
				payload["format"] = strings.TrimSpace(format)
			}
			if policy != "" {
				payload["policy"] = strings.TrimSpace(policy)
			}
			if len(tags) > 0 {
				payload["tags"] = tags
			}
			if strings.TrimSpace(options.contextName) != "" {
				payload["context"] = strings.TrimSpace(options.contextName)
			}
			ctx := cmd.Context()
			access, err := daemon.open(cmd)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			key, err := newIntentKey()
			if err != nil {
				return err
			}
			op, _, authority, err := access.submitRoot(ctx, capability.SecretsStoreV1, key, false, payload)
			if err != nil {
				return printRefusal(cmd, options.format, refusedAt(err))
			}
			if !terminal(op.State) {
				op, err = access.client.followAnsweringPlan(ctx, op.ID, authority, nil, func(waiting contract.Operation, attempt string, interaction *contract.Interaction) error {
					if interaction != nil && interaction.Kind == contract.InteractionKindCodeEntry {
						_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "sw: %s\n", interaction.Purpose)
						secretBytes, rErr := readSecretForStore(cmd, fromStdin)
						if rErr != nil {
							return rErr
						}
						ansErr := access.client.answer(ctx, waiting.ID, attempt, map[string]any{"code": string(secretBytes)})
						clear(secretBytes)
						return refusedAt(ansErr)
					}
					if interaction != nil {
						return errAskPending(waiting, attempt, hintContextFor(cmd, access.client))
					}
					return askInTerminal(cmd, access.client, waiting, attempt)
				})
				if err != nil {
					return printRefusal(cmd, options.format, err)
				}
			}
			if op.State != contract.OperationStateSucceeded {
				return printRefusal(cmd, options.format, operationFailureError(op))
			}
			hydrated, err := access.client.hydrateOperation(ctx, op)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			var out struct {
				Binding      secretBindingRow `json:"binding"`
				ProviderKind string           `json:"provider_kind"`
				ClientIDHint string           `json:"client_id_hint,omitempty"`
			}
			if err := decodeOpResult(withVerbOutput(hydrated).Result, &out); err != nil {
				return err
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, out)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Stored secret binding %s in %s (%s).\n", out.Binding.Name, out.ProviderKind, out.Binding.Provider)
			return err
		},
	}
	cmd.Flags().StringVar(&provider, "provider", "", "Target writable secret provider ID (auto-selected if omitted)")
	cmd.Flags().StringVar(&item, "item", "", "Provider item/service name (default somewhere-<name>)")
	cmd.Flags().StringVar(&format, "format", "", "Optional format validator (tailscale_oauth or raw)")
	cmd.Flags().StringVar(&policy, "policy", "", "Approval policy: ask (default), allow, or deny")
	cmd.Flags().StringSliceVar(&tags, "tag", nil, "Optional non-secret tags")
	cmd.Flags().BoolVar(&fromStdin, "stdin", false, "Read the secret value from standard input instead of prompting on the terminal")
	return cmd
}

const maxStoredSecretBytes = 4096

func readSecretForStore(cmd *cobra.Command, fromStdin bool) ([]byte, error) {
	if fromStdin {
		raw, err := io.ReadAll(io.LimitReader(cmd.InOrStdin(), maxStoredSecretBytes+1))
		if err != nil {
			return nil, err
		}
		if len(raw) > maxStoredSecretBytes {
			clear(raw)
			return nil, clierror.New("SW_SECRET_INVALID", fmt.Sprintf("secret on stdin exceeds %d bytes", maxStoredSecretBytes))
		}
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) == 0 {
			clear(raw)
			return nil, clierror.New("SW_SECRET_EMPTY", "secret value on stdin is empty").WithHint("Pipe a non-empty secret to stdin when passing --stdin.")
		}
		out := append([]byte(nil), trimmed...)
		clear(raw)
		return out, nil
	}
	if file, ok := cmd.InOrStdin().(*os.File); ok && term.IsTerminal(int(file.Fd())) {
		_, _ = fmt.Fprint(cmd.ErrOrStderr(), "Secret value (input hidden): ")
		raw, err := term.ReadPassword(int(file.Fd()))
		_, _ = fmt.Fprintln(cmd.ErrOrStderr())
		if err != nil {
			return nil, err
		}
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) == 0 {
			clear(raw)
			return nil, clierror.New("SW_SECRET_EMPTY", "secret value is empty")
		}
		out := append([]byte(nil), trimmed...)
		clear(raw)
		return out, nil
	}
	return nil, clierror.New("SW_SECRET_INTERACTIVE_REQUIRED", "storing a secret requires an interactive terminal or --stdin").WithHint("Run interactively in a TTY or pass --stdin.")
}

func submitSecretOp(cmd *cobra.Command, daemon daemonPaths, capName string, args map[string]any) (contract.Operation, error) {
	access, err := daemon.open(cmd)
	if err != nil {
		return contract.Operation{}, err
	}
	key, err := newIntentKey()
	if err != nil {
		return contract.Operation{}, err
	}
	op, _, authority, err := access.submitRoot(cmd.Context(), capName, key, false, args)
	if err != nil {
		return contract.Operation{}, refusedAt(err)
	}
	if !terminal(op.State) {
		op, err = followWithApproval(cmd.Context(), cmd, access.client, op.ID, authority, nil)
		if err != nil {
			return contract.Operation{}, refusedAt(err)
		}
	}
	if op.State != contract.OperationStateSucceeded {
		return op, operationFailureError(op)
	}
	// The submit and the follow hydrate a spilled output already; asking again reads
	// nothing then, and names the failure when the evidence could not be read.
	hydrated, err := access.client.hydrateOperation(cmd.Context(), op)
	if err != nil {
		return contract.Operation{}, err
	}
	// The secrets commands decode and print the verb's own document.
	return withVerbOutput(hydrated), nil
}

func decodeOpResult(result *map[string]any, dst any) error {
	if result == nil {
		return nil
	}
	raw, err := json.Marshal(*result)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, dst)
}

type secretItemMeta struct {
	ID     string   `json:"id" yaml:"id"`
	Title  string   `json:"title" yaml:"title"`
	Vault  string   `json:"vault,omitempty" yaml:"vault,omitempty"`
	HasOTP bool     `json:"has_otp" yaml:"has_otp"`
	Fields []string `json:"fields,omitempty" yaml:"fields,omitempty"`
}

type secretProviderItemsResult struct {
	Provider string           `json:"provider" yaml:"provider"`
	Items    []secretItemMeta `json:"items" yaml:"items"`
}

func newSecretsProvidersCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "providers",
		Short: "Inspect or manage configured secret providers and live health",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			args := map[string]any{}
			if strings.TrimSpace(options.contextName) != "" {
				args["context"] = strings.TrimSpace(options.contextName)
			}
			op, err := submitSecretOp(cmd, daemon, capability.SecretsProvidersObserveV1, args)
			if err != nil {
				return err
			}
			var res secretProvidersResult
			if err := decodeOpResult(op.Result, &res); err != nil {
				return err
			}
			if options.format == output.Quiet {
				return nil
			}
			if structured(options.format) {
				return encodeOutput(cmd.OutOrStdout(), options.format, res)
			}
			if len(res.Providers) == 0 {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "No secret providers configured. Add one with `sw secrets providers add <id> --kind 1password`.")
				return nil
			}
			for _, p := range res.Providers {
				line := fmt.Sprintf("%-18s %-14s %-15s", p.ID, p.Kind, p.State)
				if p.Vault != "" {
					line += " vault=" + p.Vault
				}
				note := strings.TrimSpace(p.Remediation)
				if note == "" {
					note = strings.TrimSpace(p.Detail)
				}
				if note != "" {
					line += " (" + note + ")"
				}
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), line)
			}
			return nil
		},
	}
	cmd.AddCommand(
		newSecretsProviderAddCommand(options, daemon),
		newSecretsProviderRemoveCommand(options, daemon),
		newSecretsProviderItemsCommand(options, daemon),
	)
	return cmd
}

func newSecretsProviderAddCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var kind, vault, authMode, account, filePath, servicePrefix string
	cmd := &cobra.Command{
		Use:   "add <id>",
		Short: "Add or update a secret provider in ~/.config/somewhere/secrets.toml",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, positional []string) error {
			args := map[string]any{
				"id":   positional[0],
				"kind": kind,
			}
			if vault != "" {
				args["vault"] = vault
			}
			if authMode != "" {
				args["auth_mode"] = authMode
			}
			if account != "" {
				args["account"] = account
			}
			if filePath != "" {
				args["path"] = filePath
			}
			if servicePrefix != "" {
				args["service_prefix"] = servicePrefix
			}
			if strings.TrimSpace(options.contextName) != "" {
				args["context"] = strings.TrimSpace(options.contextName)
			}
			op, err := submitSecretOp(cmd, daemon, capability.SecretsProviderUpsertV1, args)
			if err != nil {
				return err
			}
			if structured(options.format) && op.Result != nil {
				return encodeOutput(cmd.OutOrStdout(), options.format, *op.Result)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Configured secret provider %s (%s)\n", positional[0], kind)
			return nil
		},
	}
	cmd.Flags().StringVar(&kind, "kind", "", "Provider kind: 1password, bitwarden, keychain, secret-service, env-file")
	cmd.Flags().StringVar(&vault, "vault", "", "Optional vault name (1Password)")
	cmd.Flags().StringVar(&authMode, "auth-mode", "", "Optional auth mode: desktop-biometric, service-account, cli-session")
	cmd.Flags().StringVar(&account, "account", "", "Optional account hint (1Password)")
	cmd.Flags().StringVar(&filePath, "path", "", "Optional file path (env-file)")
	cmd.Flags().StringVar(&servicePrefix, "service-prefix", "", "Optional service prefix (keychain/secret-service)")
	_ = cmd.MarkFlagRequired("kind")
	return cmd
}

func newSecretsProviderRemoveCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	return &cobra.Command{
		Use:   "remove <id>",
		Short: "Remove a secret provider from ~/.config/somewhere/secrets.toml",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, positional []string) error {
			args := map[string]any{"id": positional[0]}
			if strings.TrimSpace(options.contextName) != "" {
				args["context"] = strings.TrimSpace(options.contextName)
			}
			op, err := submitSecretOp(cmd, daemon, capability.SecretsProviderDeleteV1, args)
			if err != nil {
				return err
			}
			if structured(options.format) && op.Result != nil {
				return encodeOutput(cmd.OutOrStdout(), options.format, *op.Result)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Removed secret provider %s\n", positional[0])
			return nil
		},
	}
}

func newSecretsProviderItemsCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var query string
	cmd := &cobra.Command{
		Use:   "items <provider>",
		Short: "Search non-secret item titles inside a configured secret provider",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, positional []string) error {
			args := map[string]any{"provider": positional[0]}
			if strings.TrimSpace(query) != "" {
				args["query"] = strings.TrimSpace(query)
			}
			if strings.TrimSpace(options.contextName) != "" {
				args["context"] = strings.TrimSpace(options.contextName)
			}
			op, err := submitSecretOp(cmd, daemon, capability.SecretsProviderItemsV1, args)
			if err != nil {
				return err
			}
			var res secretProviderItemsResult
			if err := decodeOpResult(op.Result, &res); err != nil {
				return err
			}
			if structured(options.format) {
				return encodeOutput(cmd.OutOrStdout(), options.format, res)
			}
			if len(res.Items) == 0 {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "No matching items.")
				return nil
			}
			for _, it := range res.Items {
				otpTag := ""
				if it.HasOTP {
					otpTag = " [otp]"
				}
				if it.Vault != "" {
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s  (vault=%s)%s\n", it.Title, it.Vault, otpTag)
				} else {
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s%s\n", it.Title, otpTag)
				}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&query, "query", "", "Optional substring filter on item titles")
	return cmd
}

func newSecretsBindingsCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	return &cobra.Command{
		Use:   "bindings",
		Short: "List named secret bindings (metadata only, never values)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			args := map[string]any{}
			if strings.TrimSpace(options.contextName) != "" {
				args["context"] = strings.TrimSpace(options.contextName)
			}
			op, err := submitSecretOp(cmd, daemon, capability.SecretsBindingsObserveV1, args)
			if err != nil {
				return err
			}
			var res secretBindingsResult
			if err := decodeOpResult(op.Result, &res); err != nil {
				return err
			}
			if options.format == output.Quiet {
				return nil
			}
			if structured(options.format) {
				return encodeOutput(cmd.OutOrStdout(), options.format, res)
			}
			if len(res.Bindings) == 0 {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "No secret bindings configured.")
				return nil
			}
			for _, b := range res.Bindings {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%-22s %-14s %-10s %-6s item=%q\n", b.Name, b.Provider, b.Kind, b.Policy, b.Item)
			}
			return nil
		},
	}
}

func newSecretsBindCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var provider, item, field, vault, kind, policy string
	var tags []string
	var fieldMapSpecs []string
	cmd := &cobra.Command{
		Use:   "bind <name>",
		Short: "Create or update a named secret binding (metadata only)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, positional []string) error {
			args := map[string]any{
				"name":     positional[0],
				"provider": provider,
				"item":     item,
			}
			if field != "" {
				args["field"] = field
			}
			if len(fieldMapSpecs) > 0 {
				fields := make(map[string]string, len(fieldMapSpecs))
				for _, spec := range fieldMapSpecs {
					k, v, ok := strings.Cut(spec, "=")
					k = strings.TrimSpace(k)
					v = strings.TrimSpace(v)
					if !ok || k == "" || v == "" {
						return clierror.New("SW_INTENT_ARGUMENTS", fmt.Sprintf("invalid --field-map %q; expected key=field-label", spec))
					}
					fields[k] = v
				}
				args["fields"] = fields
			}
			if vault != "" {
				args["vault"] = vault
			}
			if kind != "" {
				args["kind"] = kind
			}
			if policy != "" {
				args["policy"] = policy
			}
			if len(tags) > 0 {
				args["tags"] = tags
			}
			if strings.TrimSpace(options.contextName) != "" {
				args["context"] = strings.TrimSpace(options.contextName)
			}
			op, err := submitSecretOp(cmd, daemon, capability.SecretsBindV1, args)
			if err != nil {
				return err
			}
			if options.format == output.Quiet {
				return nil
			}
			if structured(options.format) && op.Result != nil {
				return encodeOutput(cmd.OutOrStdout(), options.format, *op.Result)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Bound secret %s -> %s (%s)\n", positional[0], provider, item)
			return nil
		},
	}
	cmd.Flags().StringVar(&provider, "provider", "", "Configured secret provider ID")
	cmd.Flags().StringVar(&item, "item", "", "Item title, ID, or variable name inside the provider")
	cmd.Flags().StringVar(&field, "field", "", "Optional field label within the item")
	cmd.Flags().StringSliceVar(&fieldMapSpecs, "field-map", nil, "Optional structured field mapping key=label (e.g. client_id=username,client_secret=credential)")
	cmd.Flags().StringVar(&vault, "vault", "", "Optional vault override")
	cmd.Flags().StringVar(&kind, "kind", "secret", "Secret kind: secret, otp, username_password, ssh_key, cert_bundle")
	cmd.Flags().StringVar(&policy, "policy", "ask", "Approval policy: ask, allow, or deny")
	cmd.Flags().StringSliceVar(&tags, "tag", nil, "Optional tags")
	_ = cmd.MarkFlagRequired("provider")
	_ = cmd.MarkFlagRequired("item")
	return cmd
}

func newSecretsUnbindCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	return &cobra.Command{
		Use:   "unbind <name>",
		Short: "Remove a named secret binding from host configuration",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, positional []string) error {
			args := map[string]any{"name": positional[0]}
			if strings.TrimSpace(options.contextName) != "" {
				args["context"] = strings.TrimSpace(options.contextName)
			}
			op, err := submitSecretOp(cmd, daemon, capability.SecretsUnbindV1, args)
			if err != nil {
				return err
			}
			if options.format == output.Quiet {
				return nil
			}
			if structured(options.format) && op.Result != nil {
				return encodeOutput(cmd.OutOrStdout(), options.format, *op.Result)
			}
			var res struct {
				Removed bool `json:"removed"`
			}
			if decodeOpResult(op.Result, &res) == nil && !res.Removed {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Secret binding %s was not configured\n", positional[0])
				return nil
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Removed secret binding %s\n", positional[0])
			return nil
		},
	}
}

func newSecretsTestCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	return &cobra.Command{
		Use:   "test <name>",
		Short: "Verify a named secret binding resolves inside swd without printing its value",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, positional []string) error {
			args := map[string]any{"name": positional[0]}
			if strings.TrimSpace(options.contextName) != "" {
				args["context"] = strings.TrimSpace(options.contextName)
			}
			op, err := submitSecretOp(cmd, daemon, capability.SecretsTestV1, args)
			if err != nil {
				return err
			}
			var res secretTestResult
			if err := decodeOpResult(op.Result, &res); err != nil {
				return err
			}
			if options.format == output.Quiet {
				if !res.OK || !res.NonEmpty {
					return clierror.New("SW_SECRET_EMPTY", fmt.Sprintf("secret binding %q resolved empty", res.Name))
				}
				return nil
			}
			if structured(options.format) {
				return encodeOutput(cmd.OutOrStdout(), options.format, res)
			}
			if !res.OK || !res.NonEmpty {
				return clierror.New("SW_SECRET_EMPTY", fmt.Sprintf("secret binding %q resolved empty (%s)", res.Name, res.Kind))
			}
			if res.TTLSeconds != nil {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "ok: %s (%s, ttl %ds)\n", res.Name, res.Kind, *res.TTLSeconds)
			} else {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "ok: %s (%s)\n", res.Name, res.Kind)
			}
			return nil
		},
	}
}

func newSecretsRunCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var secretSpecs []string
	var cwd string
	timeoutFlag := newDurationSecondsFlag(60, "")
	cmd := &cobra.Command{
		Use:   "run --secret ENV=BINDING -- <command> [args...]",
		Short: "Run a host command with secret bindings injected into env and scrubbed from output",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, positional []string) error {
			bindings := make(map[string]string, len(secretSpecs))
			for _, spec := range secretSpecs {
				envVar, binding, ok := strings.Cut(spec, "=")
				if !ok || strings.TrimSpace(envVar) == "" || strings.TrimSpace(binding) == "" {
					return clierror.New("SW_INTENT_ARGUMENTS", fmt.Sprintf("invalid --secret %q; expected ENV_VAR=binding-name", spec))
				}
				bindings[strings.TrimSpace(envVar)] = strings.TrimSpace(binding)
			}
			args := map[string]any{
				"argv":    positional,
				"secrets": bindings,
			}
			if cwd != "" {
				args["cwd"] = cwd
			}
			if timeoutSec := timeoutFlag.seconds(); timeoutSec > 0 {
				args["timeout_seconds"] = timeoutSec
			}
			if strings.TrimSpace(options.contextName) != "" {
				args["context"] = strings.TrimSpace(options.contextName)
			}
			op, err := submitSecretOp(cmd, daemon, capability.SecretsRunV1, args)
			if err != nil {
				return err
			}
			var res secretRunResult
			if err := decodeOpResult(op.Result, &res); err != nil {
				return err
			}
			if structured(options.format) {
				return encodeOutput(cmd.OutOrStdout(), options.format, res)
			}
			if res.Stdout != "" {
				_, _ = fmt.Fprint(cmd.OutOrStdout(), res.Stdout)
			}
			if res.Stderr != "" {
				_, _ = fmt.Fprint(cmd.ErrOrStderr(), res.Stderr)
			}
			if res.ExitCode != 0 {
				return clierror.New("SW_SECRET_RUN_FAILED", fmt.Sprintf("command exited with code %d", res.ExitCode))
			}
			return nil
		},
	}
	cmd.Flags().StringArrayVar(&secretSpecs, "secret", nil, "Inject binding into env as ENV_VAR=binding-name (repeatable)")
	cmd.Flags().StringVar(&cwd, "cwd", "", "Working directory")
	cmd.Flags().Var(timeoutFlag, "timeout", "Timeout in seconds or a Go duration (e.g. 30s)")
	_ = cmd.MarkFlagRequired("secret")
	return cmd
}

func newSecretsOperation(options *globalOptions, daemon daemonPaths, use, short, capName string) *cobra.Command {
	return &cobra.Command{Use: use, Short: short, Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		op, err := submitSecretOp(cmd, daemon, capName, map[string]any{})
		if err != nil {
			return err
		}
		var status secretsStatus
		if err := decodeOpResult(op.Result, &status); err != nil {
			return err
		}
		var operationErr error
		if !status.Exists {
			operationErr = clierror.New("SW_SECRETS_MISSING", "shared secrets.env does not exist").WithHint("Run sw secrets sync")
		} else if !status.Secure {
			operationErr = clierror.New("SW_SECRETS_PERMISSIONS_UNSAFE", "secrets.env permissions must be 0600")
		}
		if structured(options.format) {
			if err := encodeOutput(cmd.OutOrStdout(), options.format, status); err != nil {
				return err
			}
			return operationErr
		}
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "secrets: %s (mode %s)\n", status.Path, status.Mode)
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "names: %s\n", listOrNone(status.Names))
		if len(status.Missing) > 0 {
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "missing recommended: %s\n", strings.Join(status.Missing, ", "))
			_, _ = fmt.Fprintln(cmd.OutOrStdout(), "  add export NAME=... to ~/.zshenv, ~/.zprofile or ~/.zshrc, then run sw secrets sync")
		}
		return operationErr
	}}
}

func listOrNone(items []string) string {
	if len(items) == 0 {
		return "none"
	}
	return strings.Join(items, ", ")
}
