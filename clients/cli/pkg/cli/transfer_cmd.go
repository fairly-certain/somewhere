package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
)

const (
	viewTransfers = "transfers"
	viewArtifacts = "artifacts"
)

// transferViewRow matches TransferRow in families/machines/src/transfer_verbs.rs.
type transferViewRow struct {
	TransferID         string `json:"transfer_id" yaml:"transfer_id"`
	Machine            string `json:"machine" yaml:"machine"`
	Instance           string `json:"instance" yaml:"instance"`
	Direction          string `json:"direction" yaml:"direction"`
	RemotePath         string `json:"remote_path" yaml:"remote_path"`
	SizeBytes          uint64 `json:"size_bytes" yaml:"size_bytes"`
	SHA256             string `json:"sha256" yaml:"sha256"`
	Mode               uint32 `json:"mode" yaml:"mode"`
	State              string `json:"state" yaml:"state"`
	RouteKind          string `json:"route_kind" yaml:"route_kind"`
	ResourceGeneration uint64 `json:"resource_generation" yaml:"resource_generation"`
}

func newTransferCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "transfer",
		Aliases: []string{"transfers"},
		Short:   "Inspect, resume, and cancel verified file transfers recorded by swd",
		Long: "Lists and manages verified file transfers tracked in swd's transfers View and kernel " +
			"machine.transfer.* capabilities (ls, show, resume, cancel).",
		Args: cobra.NoArgs,
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
		},
	}
	cmd.AddCommand(
		newTransferListCommand(options, daemon),
		newTransferShowCommand(options, daemon),
		newTransferResumeCommand(options, daemon),
		newTransferCancelCommand(options, daemon),
	)
	return cmd
}

func newTransferListCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var (
		refresh       bool
		machineFilter string
		stateFilter   string
	)
	cmd := &cobra.Command{
		Use:     "ls",
		Aliases: []string{"list"},
		Short:   "List file transfers from swd's transfers View",
		Args:    cobra.NoArgs,
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
			streamsAnnotation:        "true",
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			view, err := observeQuery(cmd, daemon, viewTransfers, nil, refresh)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			rows, err := values[transferViewRow](view)
			if err != nil {
				return printRefusal(cmd, options.format, clierror.New("SW_TRANSFER_VIEW_INVALID", "invalid transfers View row").WithCause(err))
			}
			filtered := filterTransferRows(rows, machineFilter, stateFilter)
			return renderTransferList(cmd, options, filtered)
		},
	}
	cmd.Flags().BoolVar(&refresh, "refresh", false, "Ask swd to refresh the transfers View before reading")
	cmd.Flags().StringVar(&machineFilter, "machine", "", "Filter rows by machine name (exact or provider/name)")
	cmd.Flags().StringVar(&stateFilter, "state", "", "Filter rows by transfer state (e.g. committed, paused, staging)")
	return cmd
}

func newTransferShowCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var refresh bool
	cmd := &cobra.Command{
		Use:   "show <transfer-id|operation-id>",
		Short: "Show one transfer record from swd's transfers View or Operation log",
		Args:  cobra.ExactArgs(1),
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
			streamsAnnotation:        "true",
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			id := strings.TrimSpace(args[0])
			if id == "" {
				return printRefusal(cmd, options.format, clierror.New("SW_TRANSFER_INVALID", "transfer or operation identifier is required"))
			}
			view, err := observeQuery(cmd, daemon, viewTransfers, nil, refresh)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			rows, err := values[transferViewRow](view)
			if err != nil {
				return printRefusal(cmd, options.format, clierror.New("SW_TRANSFER_VIEW_INVALID", "invalid transfers View row").WithCause(err))
			}
			for _, row := range rows {
				if row.TransferID == id {
					return renderTransferDetail(cmd, options, row)
				}
			}
			if strings.HasPrefix(id, "op_") {
				access, openErr := openOperationRecords(cmd, daemon)
				if openErr != nil {
					return printRefusal(cmd, options.format, openErr)
				}
				op, opErr := access.client.operation(cmd.Context(), id)
				if opErr != nil {
					return printRefusal(cmd, options.format, refusedAt(opErr))
				}
				return renderOperation(cmd, options, op)
			}
			return printRefusal(cmd, options.format, clierror.New("SW_TRANSFER_NOT_FOUND", fmt.Sprintf("transfer %q was not found in the transfers View", id)))
		},
	}
	cmd.Flags().BoolVar(&refresh, "refresh", false, "Ask swd to refresh the transfers View before reading")
	return cmd
}

func newTransferResumeCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var (
		machine            string
		instance           string
		remotePath         string
		expectedGeneration uint64
		expectedSize       uint64
		expectedSHA256     string
		noWait             bool
	)
	cmd := &cobra.Command{
		Use:   "resume <transfer-id>",
		Short: "Verify and resume a generation-bound transfer via machine.transfer.resume.v1",
		Long: "Looks up the transfer record in swd's transfers View (unless overridden by flags), checks the " +
			"machine Generation and remote digest, and runs machine.transfer.resume.v1.",
		Args: cobra.ExactArgs(1),
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
			streamsAnnotation:        "true",
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			transferID := strings.TrimSpace(args[0])
			if transferID == "" {
				return printRefusal(cmd, options.format, clierror.New("SW_TRANSFER_INVALID", "transfer_id is required"))
			}

			var row transferViewRow
			var found bool
			if !cmd.Flags().Changed("machine") || !cmd.Flags().Changed("remote-path") ||
				!cmd.Flags().Changed("expected-generation") || !cmd.Flags().Changed("expected-size") ||
				!cmd.Flags().Changed("expected-sha256") {
				view, err := observeQuery(cmd, daemon, viewTransfers, nil, false)
				if err != nil {
					return printRefusal(cmd, options.format, err)
				}
				rows, err := values[transferViewRow](view)
				if err != nil {
					return printRefusal(cmd, options.format, clierror.New("SW_TRANSFER_VIEW_INVALID", "invalid transfers View row").WithCause(err))
				}
				for _, r := range rows {
					if r.TransferID == transferID {
						row = r
						found = true
						break
					}
				}
			}

			reqMachine := strings.TrimSpace(machine)
			if reqMachine == "" && found {
				reqMachine = strings.TrimSpace(row.Machine)
			}
			reqInstance := strings.TrimSpace(instance)
			if reqInstance == "" && found {
				reqInstance = strings.TrimSpace(row.Instance)
			}
			reqRemotePath := strings.TrimSpace(remotePath)
			if reqRemotePath == "" && found {
				reqRemotePath = strings.TrimSpace(row.RemotePath)
			}
			reqGen := expectedGeneration
			if !cmd.Flags().Changed("expected-generation") && found {
				reqGen = row.ResourceGeneration
			}
			reqSize := expectedSize
			if !cmd.Flags().Changed("expected-size") && found {
				reqSize = row.SizeBytes
			}
			reqSHA := strings.TrimSpace(expectedSHA256)
			if reqSHA == "" && found {
				reqSHA = strings.TrimSpace(row.SHA256)
			}

			if reqMachine == "" || reqRemotePath == "" || reqSHA == "" || (!found && !cmd.Flags().Changed("expected-generation")) || (!found && !cmd.Flags().Changed("expected-size")) {
				return printRefusal(cmd, options.format, clierror.New(
					"SW_TRANSFER_NOT_FOUND",
					fmt.Sprintf("transfer %q was not found in the transfers View; pass --machine, --remote-path, --expected-generation, --expected-size, and --expected-sha256 to resume explicitly", transferID),
				))
			}

			access, err := daemon.open(cmd)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			opArgs := map[string]any{
				"transfer_id":         transferID,
				"machine":             reqMachine,
				"expected_generation": reqGen,
				"remote_path":         reqRemotePath,
				"expected_size_bytes": reqSize,
				"expected_sha256":     reqSHA,
			}
			if reqInstance != "" {
				opArgs["instance"] = reqInstance
			}
			op, err := submitAndFollowUp(cmd, options, access, capability.MachineTransferResumeV1, "", noWait, opArgs)
			if err != nil {
				return printRefusal(cmd, options.format, refusedAt(err))
			}
			if noWait {
				return renderOperationRecord(cmd, options, op)
			}
			if op.State != contract.OperationStateSucceeded {
				return printRefusal(cmd, options.format, operationFailureError(op))
			}
			if resumed, ok := decodeTransferRowFromResult(op.Result); ok {
				return renderTransferDetail(cmd, options, resumed)
			}
			return renderOperation(cmd, options, op)
		},
	}
	cmd.Flags().StringVar(&machine, "machine", "", "Target machine identifier (defaults to transfers View row)")
	cmd.Flags().StringVar(&instance, "instance", "", "Optional provider instance ID")
	cmd.Flags().StringVar(&remotePath, "remote-path", "", "Remote file path (defaults to transfers View row)")
	cmd.Flags().Uint64Var(&expectedGeneration, "expected-generation", 0, "Expected machine Generation (defaults to transfers View row)")
	cmd.Flags().Uint64Var(&expectedSize, "expected-size", 0, "Expected file size in bytes (defaults to transfers View row)")
	cmd.Flags().StringVar(&expectedSHA256, "expected-sha256", "", "Expected lowercase 64-hex SHA-256 digest (defaults to transfers View row)")
	cmd.Flags().BoolVar(&noWait, "no-wait", false, "Return immediately after submitting machine.transfer.resume.v1")
	return cmd
}

func newTransferCancelCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var wait bool
	cmd := &cobra.Command{
		Use:   "cancel <operation-id>",
		Short: "Cancel an in-flight transfer Operation via kernel.operation.cancel.v1",
		Args:  cobra.ExactArgs(1),
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
			streamsAnnotation:        "true",
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			id := strings.TrimSpace(args[0])
			if id == "" {
				return printRefusal(cmd, options.format, clierror.New("SW_TRANSFER_INVALID", "operation identifier is required"))
			}
			access, err := openOperationRecords(cmd, daemon)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			ctx := cmd.Context()
			key := "cancel-" + id
			op, err := access.client.operationIntent(ctx, id, kernel.CapabilityCancel, key, map[string]any{})
			if err != nil {
				return printRefusal(cmd, options.format, refusedAt(err))
			}
			_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "Cancel of %s admitted as %s; it is %s\n", id, key, op.State)
			if !wait || terminal(op.State) {
				return renderOperationRecord(cmd, options, op)
			}
			authority, err := access.client.authority(ctx)
			if err == nil {
				op, err = followWithApproval(ctx, cmd, access.client, id, authority, streamEntries(cmd, options.format))
			}
			if err != nil {
				return printRefusal(cmd, options.format, refusedAt(err))
			}
			if options.format == output.JSONL {
				return nil
			}
			return renderOperationRecord(cmd, options, op)
		},
	}
	cmd.Flags().BoolVar(&wait, "wait", false, "Follow the Operation until it settles")
	return cmd
}

func filterTransferRows(rows []transferViewRow, machineFilter, stateFilter string) []transferViewRow {
	wantMachine := strings.TrimSpace(machineFilter)
	wantState := strings.ToLower(strings.TrimSpace(stateFilter))
	out := make([]transferViewRow, 0, len(rows))
	for _, r := range rows {
		if wantMachine != "" && r.Machine != wantMachine && !strings.HasSuffix(r.Machine, "/"+wantMachine) {
			continue
		}
		if wantState != "" && strings.ToLower(strings.TrimSpace(r.State)) != wantState {
			continue
		}
		out = append(out, r)
	}
	return out
}

func decodeTransferRowFromResult(res *map[string]any) (transferViewRow, bool) {
	if res == nil || len(*res) == 0 {
		return transferViewRow{}, false
	}
	raw, err := json.Marshal(*res)
	if err != nil {
		return transferViewRow{}, false
	}
	var wrap struct {
		Transfer *transferViewRow `json:"transfer"`
	}
	if err := json.Unmarshal(raw, &wrap); err == nil && wrap.Transfer != nil && wrap.Transfer.TransferID != "" {
		return *wrap.Transfer, true
	}
	var direct transferViewRow
	if err := json.Unmarshal(raw, &direct); err == nil && direct.TransferID != "" {
		return direct, true
	}
	return transferViewRow{}, false
}

func renderTransferList(cmd *cobra.Command, options *globalOptions, rows []transferViewRow) error {
	if options.format == output.Quiet {
		out := cmd.OutOrStdout()
		for _, r := range rows {
			_, _ = fmt.Fprintln(out, r.TransferID)
		}
		return nil
	}
	if encodedData(options.format) {
		return encodeOutput(cmd.OutOrStdout(), options.format, map[string]any{"transfers": rows})
	}
	return writeTransfersTable(cmd.OutOrStdout(), rows)
}

func writeTransfersTable(w io.Writer, rows []transferViewRow) error {
	if len(rows) == 0 {
		_, err := fmt.Fprintln(w, "No transfers recorded.")
		return err
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "TRANSFER_ID\tMACHINE\tDIRECTION\tSTATE\tROUTE\tSIZE\tGEN\tPATH")
	for _, r := range rows {
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%d\t%d\t%s\n",
			r.TransferID, r.Machine, r.Direction, r.State, r.RouteKind, r.SizeBytes, r.ResourceGeneration, r.RemotePath)
	}
	return tw.Flush()
}

func renderTransferDetail(cmd *cobra.Command, options *globalOptions, row transferViewRow) error {
	if options.format == output.Quiet {
		_, err := fmt.Fprintln(cmd.OutOrStdout(), row.TransferID)
		return err
	}
	if encodedData(options.format) {
		return encodeOutput(cmd.OutOrStdout(), options.format, row)
	}
	tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintf(tw, "transfer_id\t%s\n", row.TransferID)
	_, _ = fmt.Fprintf(tw, "machine\t%s\n", row.Machine)
	if row.Instance != "" {
		_, _ = fmt.Fprintf(tw, "instance\t%s\n", row.Instance)
	}
	_, _ = fmt.Fprintf(tw, "direction\t%s\n", row.Direction)
	_, _ = fmt.Fprintf(tw, "remote_path\t%s\n", row.RemotePath)
	_, _ = fmt.Fprintf(tw, "state\t%s\n", row.State)
	_, _ = fmt.Fprintf(tw, "route_kind\t%s\n", row.RouteKind)
	_, _ = fmt.Fprintf(tw, "size_bytes\t%d\n", row.SizeBytes)
	_, _ = fmt.Fprintf(tw, "sha256\t%s\n", row.SHA256)
	_, _ = fmt.Fprintf(tw, "mode\t%04o\n", row.Mode)
	_, _ = fmt.Fprintf(tw, "generation\t%d\n", row.ResourceGeneration)
	return tw.Flush()
}
