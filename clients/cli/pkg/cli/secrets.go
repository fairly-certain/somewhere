package cli

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
)

type secretsStatus struct {
	Path    string   `json:"path" yaml:"path"`
	Exists  bool     `json:"exists" yaml:"exists"`
	Secure  bool     `json:"secure" yaml:"secure"`
	Mode    string   `json:"mode,omitempty" yaml:"mode,omitempty"`
	Names   []string `json:"names" yaml:"names"`
	Missing []string `json:"missing,omitempty" yaml:"missing,omitempty"`
}

func newSecretsCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	command := &cobra.Command{Use: "secrets", Short: "Synchronize and inspect the shared machine secrets file through swd", Args: cobra.NoArgs}
	command.AddCommand(
		newSecretsOperation(options, daemon, "sync", "Extract exported secret assignments from zsh startup files", capability.SecretsSyncV1),
		newSecretsOperation(options, daemon, "check", "Check shared secrets names and file permissions", capability.SecretsCheckV1),
	)
	return command
}

func newSecretsOperation(options *globalOptions, daemon daemonPaths, use, short, capName string) *cobra.Command {
	return &cobra.Command{Use: use, Short: short, Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		access, err := daemon.open(cmd)
		if err != nil {
			return err
		}
		key, err := newIntentKey()
		if err != nil {
			return err
		}
		op, _, authority, err := access.submitRoot(cmd.Context(), capName, key, false, map[string]any{})
		if err != nil {
			return refusedAt(err)
		}
		if !terminal(op.State) {
			op, err = followWithApproval(cmd.Context(), cmd, access.client, op.ID, authority, nil)
			if err != nil {
				return refusedAt(err)
			}
		}
		if op.State != contract.OperationStateSucceeded {
			return operationFailureError(op)
		}
		var status secretsStatus
		if op.Result != nil {
			raw, marshalErr := json.Marshal(*op.Result)
			if marshalErr != nil {
				return marshalErr
			}
			if unmarshalErr := json.Unmarshal(raw, &status); unmarshalErr != nil {
				return unmarshalErr
			}
		}
		var operationErr error
		if !status.Exists {
			operationErr = clierror.New("SW_SECRETS_MISSING", "shared secrets.env does not exist").WithHint("Run sw secrets sync")
		} else if !status.Secure {
			operationErr = clierror.New("SW_SECRETS_PERMISSIONS_UNSAFE", "secrets.env permissions must be 0600")
		}
		if structured(options.format) {
			if err := output.Encode(cmd.OutOrStdout(), options.format, status); err != nil {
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
