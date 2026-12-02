package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
)

const gitMirrorUnit = "sw-git-mirror.service"

func newHostMirror(options *globalOptions, daemon daemonPaths) *cobra.Command {
	command := &cobra.Command{Use: "mirror", Short: "Keep host Git mirrors of the manifest's repositories and serve them to guests", Args: cobra.NoArgs,
		Long: "Bare mirrors of every repository in the provisioning manifest live under ~/.local/share/somewhere/mirrors, " +
			"fetched from GitLab with the host's SSH setup. swd refreshes them on a schedule (gitlab.mirror.refresh.v1); " +
			"guests read them from git://host.sw.internal/<GitLab path>.git. See docs/machines/git-mirror.md."}
	command.AddCommand(newHostMirrorStatus(options, daemon), newHostMirrorServe(options, daemon))
	return command
}

type mirrorViewRow struct {
	Path          string     `json:"path"`
	GitLabPath    string     `json:"gitlab_path"`
	State         string     `json:"state"`
	DefaultBranch string     `json:"default_branch"`
	Head          string     `json:"head"`
	FetchedAt     *time.Time `json:"fetched_at"`
	Error         string     `json:"error"`
}

func newHostMirrorStatus(options *globalOptions, daemon daemonPaths) *cobra.Command {
	refresh := false
	command := &cobra.Command{
		Use:   "status",
		Short: "Read each mirror's state, default head and last fetch from swd's mirrors View",
		Args:  cobra.NoArgs,
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
			streamsAnnotation:        "true",
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			view, err := observe(cmd, daemon, "mirrors", refresh)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			records, err := values[mirrorViewRow](view)
			if err != nil {
				return err
			}
			return printObserved(cmd, options.format, view, func(w io.Writer) error {
				if len(records) == 0 {
					_, err := fmt.Fprintln(w, "no mirrors observed yet")
					return err
				}
				for _, record := range records {
					fetched := "never"
					if record.FetchedAt != nil {
						fetched = record.FetchedAt.Format("2006-01-02 15:04 MST")
					}
					head := record.Head
					if len(head) > 12 {
						head = head[:12]
					}
					_, _ = fmt.Fprintf(w, "%-8s %-55s %s %-12s fetched %s\n", record.State, record.Path, record.DefaultBranch, head, fetched)
				}
				return nil
			})
		},
	}
	command.Flags().BoolVar(&refresh, "refresh", false, "Ask swd to run gitlab.mirror.refresh.v1 now and wait for it")
	return command
}

type mirrorServeResult struct {
	Unit    string `json:"unit" yaml:"unit"`
	Path    string `json:"path" yaml:"path"`
	Listen  string `json:"listen,omitempty" yaml:"listen,omitempty"`
	Network string `json:"network,omitempty" yaml:"network,omitempty"`
	Active  string `json:"active" yaml:"active"`
	Removed bool   `json:"removed,omitempty" yaml:"removed,omitempty"`
}

func newHostMirrorServe(options *globalOptions, daemon daemonPaths) *cobra.Command {
	remove := false
	command := &cobra.Command{Use: "serve", Short: "Serve the mirrors read-only to guests on the Somewhere bridge as a systemd user unit", Args: cobra.NoArgs,
		Long: "Writes and starts " + gitMirrorUnit + " through swd: git daemon, upload-pack only, listening on firecracker.host_address alone, " +
			"with an access hook that admits only clients on that address's /24. --remove stops and removes the unit; the mirrors stay.",
		RunE: func(cmd *cobra.Command, _ []string) error {
			args := map[string]any{"remove": remove}
			if !remove && options.config.Firecracker.HostAddress != "" {
				args["address"] = options.config.Firecracker.HostAddress
			}
			result, err := submitSimpleOperation[mirrorServeResult](cmd, daemon, capability.MirrorServeV1, args)
			if err != nil {
				return err
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, result)
			}
			if result.Removed {
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "Removed %s; the mirrors stay on disk.\n", gitMirrorUnit)
			} else {
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "%s is %s: git://%s/<GitLab path>.git for %s.\n", gitMirrorUnit, result.Active, result.Listen, result.Network)
			}
			return err
		}}
	command.Flags().BoolVar(&remove, "remove", false, "Stop and remove the unit")
	return command
}

func submitSimpleOperation[T any](cmd *cobra.Command, daemon daemonPaths, capName string, arguments map[string]any) (T, error) {
	var zero T
	access, err := daemon.open(cmd)
	if err != nil {
		return zero, err
	}
	key, err := newIntentKey()
	if err != nil {
		return zero, err
	}
	op, _, authority, err := access.submitRoot(cmd.Context(), capName, key, false, arguments)
	if err != nil {
		return zero, refusedAt(err)
	}
	if !terminal(op.State) {
		op, err = followWithApproval(cmd.Context(), cmd, access.client, op.ID, authority, nil)
		if err != nil {
			return zero, refusedAt(err)
		}
	}
	if op.State != contract.OperationStateSucceeded {
		return zero, operationFailureError(op)
	}
	if op.Result == nil {
		return zero, nil
	}
	fields := *op.Result
	if ref, _ := fields["output_artifact"].(string); ref != "" {
		fields, err = access.client.readEvidenceObject(cmd.Context(), ref)
		if err != nil {
			return zero, fmt.Errorf("read output of %s: %w", capName, err)
		}
	}
	raw, err := json.Marshal(fields)
	if err != nil {
		return zero, err
	}
	var out T
	if err := json.Unmarshal(raw, &out); err != nil {
		return zero, err
	}
	return out, nil
}
