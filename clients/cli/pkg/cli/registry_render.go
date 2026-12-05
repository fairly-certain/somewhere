package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
)

func runDynamicCapability(cmd *cobra.Command, options *globalOptions, daemon daemonPaths, capabilityName, key string, noWait bool, columns []string, arguments map[string]any) error {
	explicit := key != ""
	if explicit && !intentKeyPattern.MatchString(key) {
		return printRefusal(cmd, options.format, clierror.New("SW_INTENT_KEY", "--key takes 1 to 128 letters, digits, dots, dashes and underscores, starting with a letter or digit"))
	}
	if !explicit {
		var err error
		if key, err = newIntentKey(); err != nil {
			return err
		}
	}

	access, err := daemon.open(cmd)
	if err != nil {
		return printRefusal(cmd, options.format, err)
	}
	op, accepted, authority, err := access.submitRoot(cmd.Context(), capabilityName, key, explicit, arguments)
	if err != nil {
		return printRefusal(cmd, options.format, refusedAt(err))
	}
	if options.format != output.Quiet {
		verb := "Accepted"
		if !accepted {
			verb = "Following"
		}
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "%s %s: %s (key %s)\n", verb, op.ID, capabilityName, key)
	}
	if noWait {
		if options.format == output.Quiet {
			return nil
		}
		return renderOperation(cmd, options, op)
	}

	settled, err := followWithTwoStageInterrupt(
		cmd.Context(),
		cmd,
		access.client,
		op.ID,
		authority,
		streamEntries(cmd, options.format),
		func(waitingOp contract.Operation, attempt string, interaction *contract.Interaction) error {
			if interaction == nil {
				return askInTerminal(cmd, access.client, waitingOp, attempt)
			}
			return answerInteractionInTerminal(cmd, access.client, waitingOp, attempt, interaction)
		},
	)
	if err != nil {
		return printRefusal(cmd, options.format, refusedAt(err))
	}

	if settled.State != contract.OperationStateSucceeded {
		return printRefusal(cmd, options.format, operationFailureError(settled))
	}
	if options.format == output.Quiet || options.format == output.JSONL {
		return nil
	}
	var payload any = settled
	if settled.Result != nil {
		payload = *settled.Result
	}
	if structured(options.format) {
		return encodeOutput(cmd.OutOrStdout(), options.format, payload)
	}
	if len(columns) == 0 && settled.Capability == capability.PlacementPlanV1 && settled.Result != nil {
		if handled, err := renderPlacementPlanForDaemon(cmd.Context(), access.client, cmd.OutOrStdout(), *settled.Result); handled || err != nil {
			return err
		}
	}
	return renderDynamicResult(cmd.Context(), access.client, cmd.OutOrStdout(), options.noColor, settled, columns)
}

func sendDynamicCancel(client daemonClient, opID string, errOut io.Writer) {
	cancelCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	key, err := newIntentKey()
	if err != nil {
		return
	}
	if _, err := client.operationIntent(cancelCtx, opID, kernel.CapabilityCancel, key, map[string]any{}); err == nil {
		_, _ = fmt.Fprintf(errOut, "sw: requested cancel for %s\n", opID)
	}
}

func answerInteractionInTerminal(cmd *cobra.Command, client daemonClient, op contract.Operation, attempt string, interaction *contract.Interaction) error {
	var tty io.ReadCloser
	ok := false
	if !isNonInteractiveCmd(cmd) {
		tty, ok = openTerminal()
	}
	if !ok {
		return clierror.New(
			"SW_INTERACTION_REQUIRED",
			fmt.Sprintf("%s (%s) waits for %s (attempt %s)", op.Capability, op.ID, cmpOr(interaction.Purpose, string(interaction.Kind)), attempt),
		).WithOperation(op.ID).WithExitCode(exitInteractionRequired).WithHint(
			fmt.Sprintf("Answer with `sw operation answer %s --attempt %s`.", op.ID, attempt),
		)
	}
	defer func() { _ = tty.Close() }()

	stderr := cmd.ErrOrStderr()
	if interaction.Purpose != "" {
		_, _ = fmt.Fprintf(stderr, "sw: %s\n", interaction.Purpose)
	}

	args := map[string]any{}
	switch interaction.Kind {
	case contract.InteractionKindConfirm:
		reader := bufio.NewReader(tty)
		var reply string
		for {
			_, _ = fmt.Fprintf(stderr, "sw: Confirm %s? [y/N] ", op.Capability)
			line, readErr := reader.ReadString('\n')
			if readErr != nil && !errors.Is(readErr, io.EOF) {
				return readErr
			}
			switch strings.ToLower(strings.TrimSpace(line)) {
			case "y", "yes":
				reply = "once"
			case "n", "no", "":
				reply = "reject"
			default:
				if errors.Is(readErr, io.EOF) {
					reply = "reject"
					break
				}
				_, _ = fmt.Fprintf(stderr, "sw: unrecognized input %q; please enter y or n.\n", strings.TrimSpace(line))
				continue
			}
			break
		}
		args["reply"] = reply
	case contract.InteractionKindBrowserSignIn:
		_, _ = fmt.Fprintf(stderr, "sw: Press Enter after completing browser sign-in... ")
		_, _ = readLineFrom(tty)
	case contract.InteractionKindCodeEntry, contract.InteractionKindLocalAdminPassword, contract.InteractionKindMfa:
		_, _ = fmt.Fprintf(stderr, "sw: Enter code: ")
		secret, err := readSecretFrom(tty)
		if err != nil {
			return err
		}
		args["code"] = strings.TrimSpace(secret)
		defer clear([]byte(secret))
	case contract.InteractionKindInput, contract.InteractionKindSelect:
		_, _ = fmt.Fprintf(stderr, "sw: Enter value: ")
		var (
			val string
			err error
		)
		if interaction.SecretPath != contract.InteractionSecretPathNone && interaction.SecretPath != "" {
			val, err = readSecretFrom(tty)
		} else {
			val, err = readLineFrom(tty)
		}
		if err != nil {
			return err
		}
		args["value"] = strings.TrimSpace(val)
	default:
		return clierror.New(
			"SW_INTERACTION_REQUIRED",
			fmt.Sprintf("%s (%s) waits for unsupported interaction %s (attempt %s)", op.Capability, op.ID, interaction.Kind, attempt),
		).WithOperation(op.ID).WithExitCode(exitInteractionRequired).WithHint(
			fmt.Sprintf("Answer with `sw operation answer %s --attempt %s`.", op.ID, attempt),
		)
	}

	return refusedAt(client.answer(cmd.Context(), op.ID, attempt, args))
}

func readLineFrom(r io.Reader) (string, error) {
	line, err := bufio.NewReader(r).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func readSecretFrom(r io.Reader) (string, error) {
	if f, ok := r.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		b, err := term.ReadPassword(int(f.Fd()))
		if err != nil {
			return "", err
		}
		defer clear(b)
		return string(b), nil
	}
	return readLineFrom(r)
}

func operationFailureError(op contract.Operation) error {
	if op.Result != nil {
		if rawErr, ok := (*op.Result)["error"]; ok {
			data, err := json.Marshal(rawErr)
			var detail contract.ErrorDetail
			if err == nil && json.Unmarshal(data, &detail) == nil && detail.Message != "" {
				return (&daemonRefusal{operation: op.ID, detail: detail}).asCLIError()
			}
		}
	}
	return clierror.New("SW_OPERATION_"+strings.ToUpper(string(op.State)), fmt.Sprintf("%s ended %s", op.ID, op.State)).
		WithOperation(op.ID)
}

func renderDynamicResult(ctx context.Context, client daemonClient, w io.Writer, noColor bool, op contract.Operation, columns []string) error {
	op, _, _ = client.hydrateOutputPointer(ctx, op)
	if op.Result == nil || len(*op.Result) == 0 {
		_, err := fmt.Fprintf(w, "%s\t%s\t%s\n", op.ID, op.Capability, op.State)
		return err
	}
	res := *op.Result
	if len(columns) == 0 && op.Capability == capability.PlacementPlanV1 {
		if handled, err := renderPlacementPlanResult(w, res); handled || err != nil {
			return err
		}
	}
	if len(columns) > 0 {
		if rows, ok := findRowSlice(res); ok {
			return renderObjectSliceTable(w, noColor, rows, columns)
		}
	}
	if summary, ok := res["summary"].(string); ok && summary != "" {
		if _, err := fmt.Fprintln(w, summary); err != nil {
			return err
		}
		return nil
	}
	table := output.NewHumanTable(w, noColor, "FIELD", "VALUE")
	keys := make([]string, 0, len(res))
	for k := range res {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		table.AddRow(strings.ToUpper(k), formatCell(res[k]))
	}
	return table.Render()
}

func findRowSlice(res map[string]any) ([]map[string]any, bool) {
	for _, key := range []string{"rows", "items", "entries", "repositories", "machines"} {
		if rows, ok := asObjectSlice(res[key]); ok {
			return rows, true
		}
	}
	keys := make([]string, 0, len(res))
	for k := range res {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if rows, ok := asObjectSlice(res[k]); ok {
			return rows, true
		}
	}
	return nil, false
}

func asObjectSlice(v any) ([]map[string]any, bool) {
	list, ok := v.([]any)
	if !ok {
		return nil, false
	}
	out := make([]map[string]any, 0, len(list))
	for _, item := range list {
		obj, ok := item.(map[string]any)
		if !ok {
			return nil, false
		}
		out = append(out, obj)
	}
	return out, true
}

func renderViewRowsTable(w io.Writer, noColor bool, rawRows []json.RawMessage, columns []string) error {
	if len(rawRows) == 0 {
		_, err := fmt.Fprintln(w, "no rows (try --refresh to trigger a fresh read, or -o json to inspect coverage)")
		return err
	}
	rows := make([]map[string]any, 0, len(rawRows))
	for _, raw := range rawRows {
		var obj map[string]any
		if err := json.Unmarshal(raw, &obj); err != nil {
			return err
		}
		if curr, ok := obj["current"].(map[string]any); ok {
			merged := maps.Clone(curr)
			if _, hasKey := merged["key"]; !hasKey {
				if keyVal, ok := obj["key"]; ok {
					merged["key"] = keyVal
				}
			}
			rows = append(rows, merged)
		} else {
			rows = append(rows, obj)
		}
	}
	return renderObjectSliceTable(w, noColor, rows, columns)
}

func renderObjectSliceTable(w io.Writer, noColor bool, rows []map[string]any, columns []string) error {
	if len(rows) == 0 {
		_, err := fmt.Fprintln(w, "no rows (try --refresh to trigger a fresh read, or -o json to inspect coverage)")
		return err
	}
	cols := columns
	if len(cols) == 0 {
		cols = discoverScalarColumns(rows)
	}
	headers := make([]string, len(cols))
	for i, c := range cols {
		headers[i] = strings.ToUpper(c)
	}
	table := output.NewHumanTable(w, noColor, headers...)
	for _, row := range rows {
		cells := make([]string, len(cols))
		for i, c := range cols {
			cells[i] = formatCell(row[c])
		}
		table.AddRow(cells...)
	}
	return table.Render()
}

func discoverScalarColumns(rows []map[string]any) []string {
	seen := map[string]bool{}
	var cols []string
	for _, row := range rows {
		for k, v := range row {
			if seen[k] {
				continue
			}
			switch v.(type) {
			case string, float64, bool, int, int64:
				seen[k] = true
				cols = append(cols, k)
			}
		}
	}
	sort.Strings(cols)
	if len(cols) == 0 {
		for k := range rows[0] {
			cols = append(cols, k)
		}
		sort.Strings(cols)
	}
	if len(cols) > 6 {
		cols = cols[:6]
	}
	return cols
}

func formatCell(v any) string {
	if v == nil {
		return "-"
	}
	switch typed := v.(type) {
	case string:
		if typed == "" {
			return "-"
		}
		return typed
	case bool:
		return strconv.FormatBool(typed)
	case float64:
		if typed == float64(int64(typed)) {
			return strconv.FormatInt(int64(typed), 10)
		}
		return strconv.FormatFloat(typed, 'f', -1, 64)
	case int64:
		return strconv.FormatInt(typed, 10)
	default:
		data, err := json.Marshal(typed)
		if err != nil {
			return fmt.Sprint(typed)
		}
		return string(data)
	}
}
