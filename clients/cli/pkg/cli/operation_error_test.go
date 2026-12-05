package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"
)

func TestMachineFactsTypedFailureNamesOperationIDAcrossFormats(t *testing.T) {
	f := newFakeForged(t)
	reason := "SW_MACHINE_FACTS_UNREACHABLE"
	hint := "Wake the machine with forge machine wake int-9313."
	f.failure = &contract.ErrorDetail{
		Code:    contract.ErrorCodeFailed,
		Reason:  &reason,
		Message: "guest did not answer the probe",
		Hint:    &hint,
	}

	// Table / human terminal output: typed error names the Operation ID, reason, message and hint.
	_, _, err := f.run(t, "machine", "facts", "apple/int-9313")
	if errorCode(err) != reason {
		t.Fatalf("errorCode = %q, want %q (err=%v)", errorCode(err), reason, err)
	}
	wantOp := "op_01JBQ8M7A4C6E8G0J274N6Q8S1"
	if got := clierror.OperationID(err); got != wantOp {
		t.Fatalf("OperationID = %q, want %q", got, wantOp)
	}
	for _, want := range []string{reason, "guest did not answer the probe", "(operation " + wantOp + ")", "Hint: " + hint} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("human error missing %q:\n%s", want, err.Error())
		}
	}

	// JSON and JSONL structured output include top-level "operation" alongside the ErrorDetail.
	for i, format := range []string{"json", "jsonl"} {
		stdout, _, err := f.run(t, "machine", "facts", "apple/int-9313", "-o", format)
		expectedOp := "op_01JBQ8M7A4C6E8G0J274N6Q8S" + string(rune('2'+i))
		if errorCode(err) != reason {
			t.Fatalf("-o %s: errorCode = %q, err = %v", format, errorCode(err), err)
		}
		var doc struct {
			ContractVersion int                  `json:"contract_version"`
			Operation       string               `json:"operation"`
			Error           contract.ErrorDetail `json:"error"`
		}
		if decErr := json.Unmarshal([]byte(stdout), &doc); decErr != nil {
			t.Fatalf("-o %s: invalid JSON (%v):\n%s", format, decErr, stdout)
		}
		if doc.ContractVersion != 9 || doc.Operation != expectedOp || doc.Error.Message != "guest did not answer the probe" ||
			doc.Error.Reason == nil || *doc.Error.Reason != reason {
			t.Fatalf("-o %s: unexpected document: %+v\nraw:\n%s", format, doc, stdout)
		}
		if format == "jsonl" && strings.Count(strings.TrimSpace(stdout), "\n") != 0 {
			t.Fatalf("-o jsonl should be one line:\n%s", stdout)
		}
	}

	// YAML structured output includes operation: op_... and omits empty optional ErrorDetail fields.
	stdout, _, err := f.run(t, "machine", "facts", "apple/int-9313", "-o", "yaml")
	if errorCode(err) != reason {
		t.Fatalf("-o yaml: errorCode = %q, err = %v", errorCode(err), err)
	}
	var yamlDoc map[string]any
	if decErr := yaml.Unmarshal([]byte(stdout), &yamlDoc); decErr != nil {
		t.Fatalf("-o yaml: invalid YAML (%v):\n%s", decErr, stdout)
	}
	if yamlDoc["operation"] != "op_01JBQ8M7A4C6E8G0J274N6Q8S4" {
		t.Fatalf("-o yaml: operation = %v, want op_01JBQ8M7A4C6E8G0J274N6Q8S4\n%s", yamlDoc["operation"], stdout)
	}
	if strings.Contains(stdout, ": null") {
		t.Fatalf("-o yaml should omit empty optional ErrorDetail fields:\n%s", stdout)
	}
}

func TestLifecycleFailureStructuredOutputIncludesOperationID(t *testing.T) {
	f := newFakeForged(t)
	reason := "SW_CHILD_FAILED"
	hint := "Check the child build log."
	f.failure = &contract.ErrorDetail{
		Code:    contract.ErrorCodeFailed,
		Reason:  &reason,
		Message: "The build stage ended faulted.",
		Hint:    &hint,
	}

	jsonOut, _, err := f.run(t, "machine", "provision", "int-1001", "-o", "json")
	if errorCode(err) != reason || !strings.Contains(err.Error(), "op_01JBQ8M7A4C6E8G0J274N6Q8S1") {
		t.Fatalf("json err = %v", err)
	}
	var doc map[string]any
	if decErr := json.Unmarshal([]byte(jsonOut), &doc); decErr != nil {
		t.Fatalf("json decode: %v\n%s", decErr, jsonOut)
	}
	if doc["operation"] != "op_01JBQ8M7A4C6E8G0J274N6Q8S1" {
		t.Fatalf("json operation = %v\n%s", doc["operation"], jsonOut)
	}

	yamlOut, _, err := f.run(t, "machine", "provision", "int-1001", "-o", "yaml")
	if errorCode(err) != reason || !strings.Contains(err.Error(), "op_01JBQ8M7A4C6E8G0J274N6Q8S2") {
		t.Fatalf("yaml err = %v", err)
	}
	var yamlDoc map[string]any
	if decErr := yaml.Unmarshal([]byte(yamlOut), &yamlDoc); decErr != nil {
		t.Fatalf("yaml decode: %v\n%s", decErr, yamlOut)
	}
	if yamlDoc["operation"] != "op_01JBQ8M7A4C6E8G0J274N6Q8S2" {
		t.Fatalf("yaml operation = %v\n%s", yamlDoc["operation"], yamlOut)
	}
}

func TestOperationFailureBuildersAlwaysIncludeOperationID(t *testing.T) {
	reason := "SW_PROVIDER_REFUSED"
	hint := "Check provider quota."
	withDetail := func(id string) contract.Operation {
		res := map[string]any{
			"error": map[string]any{
				"code":    "failed",
				"reason":  reason,
				"message": "provider refused the request",
				"hint":    hint,
			},
		}
		return contract.Operation{ID: id, State: contract.OperationStateFailed, Result: &res}
	}
	withoutDetail := func(id string) contract.Operation {
		return contract.Operation{ID: id, State: contract.OperationStateFaulted}
	}

	cases := []struct {
		name string
		opID string
		err  error
	}{
		{"operationFailureError/typed", "op_fail_1", operationFailureError(withDetail("op_fail_1"))},
		{"operationFailureError/fallback", "op_fail_2", operationFailureError(withoutDetail("op_fail_2"))},
		{"settledResult/typed", "op_settled_1", settledResult(withDetail("op_settled_1"), &map[string]any{})},
		{"settledResult/fallback", "op_settled_2", settledResult(withoutDetail("op_settled_2"), &map[string]any{})},
		{"lifecycleResult/typed", "op_life_1", func() error {
			_, err := lifecycleResult(t.Context(), daemonClient{}, withDetail("op_life_1"))
			return err
		}()},
		{"lifecycleResult/fallback", "op_life_2", func() error {
			_, err := lifecycleResult(t.Context(), daemonClient{}, withoutDetail("op_life_2"))
			return err
		}()},
		{"checkpointResult/typed", "op_chk_1", func() error {
			_, err := checkpointResult(t.Context(), daemonClient{}, withDetail("op_chk_1"), "revert")
			return err
		}()},
		{"checkpointResult/fallback", "op_chk_2", func() error {
			_, err := checkpointResult(t.Context(), daemonClient{}, withoutDetail("op_chk_2"), "revert")
			return err
		}()},
		{"actionResult/typed", "op_act_1", func() error { _, err := actionResult(withDetail("op_act_1"), viewMachine{}, "wake"); return err }()},
		{"actionResult/fallback", "op_act_2", func() error { _, err := actionResult(withoutDetail("op_act_2"), viewMachine{}, "wake"); return err }()},
		{"vpnSettled/typed", "op_vpn_1", func() error { _, err := vpnSettled(t.Context(), daemonClient{}, withDetail("op_vpn_1")); return err }()},
		{"vpnSettled/fallback", "op_vpn_2", func() error { _, err := vpnSettled(t.Context(), daemonClient{}, withoutDetail("op_vpn_2")); return err }()},
		{"printSetup/typed", "op_setup_1", printSetup(t.Context(), daemonClient{}, &cobra.Command{}, output.Table, withDetail("op_setup_1"))},
		{"printSetup/fallback", "op_setup_2", printSetup(t.Context(), daemonClient{}, &cobra.Command{}, output.Table, withoutDetail("op_setup_2"))},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.err == nil {
				t.Fatal("expected error, got nil")
			}
			if got := operationIDOf(tc.err); got != tc.opID {
				t.Fatalf("operationIDOf() = %q, want %q (err=%v)", got, tc.opID, tc.err)
			}
			if !strings.Contains(tc.err.Error(), tc.opID) {
				t.Fatalf("human error %q does not contain %q", tc.err.Error(), tc.opID)
			}
			resp := structuredError(tc.err)
			if resp.Operation != tc.opID {
				t.Fatalf("structuredError.Operation = %q, want %q", resp.Operation, tc.opID)
			}
			// Check VPN structured wrapper too when applicable.
			if strings.HasPrefix(tc.name, "vpnSettled/") {
				vpnResp := structuredVPNError(tc.err)
				if vpnResp.Operation != tc.opID {
					t.Fatalf("structuredVPNError.Operation = %q, want %q", vpnResp.Operation, tc.opID)
				}
			}
		})
	}
}

func TestDaemonRefusalExtractsOperationIDFromTypedDetails(t *testing.T) {
	undoOp := "op_undo_1"
	intentOp := "op_intent_1"
	actionOp := "op_action_1"
	reason := "SW_REFUSED"

	cases := []struct {
		name   string
		detail contract.ErrorDetail
		wantOp string
	}{
		{
			name: "undo detail",
			detail: contract.ErrorDetail{
				Code:    contract.ErrorCodeNoCompensation,
				Reason:  &reason,
				Message: "cannot undo",
				Undo: &struct {
					Capability      *contract.Capability  `json:"capability,omitempty"`
					Operation       *contract.OperationID `json:"operation,omitempty"`
					RemainingEffect *string               `json:"remaining_effect,omitempty"`
				}{Operation: &undoOp},
			},
			wantOp: undoOp,
		},
		{
			name: "when_busy detail",
			detail: contract.ErrorDetail{
				Code:    contract.ErrorCodeWhenBusyRejected,
				Reason:  &reason,
				Message: "busy",
				WhenBusy: &struct {
					Capability contract.Capability  `json:"capability"`
					Declared   string               `json:"declared"`
					Operation  contract.OperationID `json:"operation"`
					Refused    string               `json:"refused"`
				}{Operation: "op_busy_1", Capability: "machine.start.v1", Declared: "reject", Refused: "steer"},
			},
			wantOp: "op_busy_1",
		},
		{
			name: "intent conflict detail",
			detail: contract.ErrorDetail{
				Code:    contract.ErrorCodeIntentConflict,
				Reason:  &reason,
				Message: "key already used",
				Intent: &struct {
					ExistingDigest    *contract.Digest      `json:"existing_digest,omitempty"`
					ExistingOperation *contract.OperationID `json:"existing_operation,omitempty"`
					Key               string                `json:"key"`
					ReceivedDigest    *contract.Digest      `json:"received_digest,omitempty"`
				}{Key: "k1", ExistingOperation: &intentOp},
			},
			wantOp: intentOp,
		},
		{
			name: "action detail",
			detail: contract.ErrorDetail{
				Code:    contract.ErrorCodeDecisionPending,
				Reason:  &reason,
				Message: "waiting for approval",
				Actions: &[]contract.ErrorAction{{Kind: contract.ErrorActionKindInteraction, Title: "Answer", Operation: &actionOp}},
			},
			wantOp: actionOp,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := (&daemonRefusal{detail: tc.detail}).asCLIError()
			if got := operationIDOf(err); got != tc.wantOp {
				t.Fatalf("operationIDOf = %q, want %q", got, tc.wantOp)
			}
			if !strings.Contains(err.Error(), "(operation "+tc.wantOp+")") {
				t.Fatalf("error %q missing operation suffix", err.Error())
			}
		})
	}
}

func TestStructuredErrorOmitsOperationWhenUnavailable(t *testing.T) {
	err := clierror.New("SW_DIAGNOSIS_PROFILE", "--profile is learner or network, not weather")
	var out bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&out)

	returned := printRefusal(cmd, output.JSON, err)
	if !errors.Is(returned, err) {
		t.Fatalf("printRefusal returned %v, want %v", returned, err)
	}
	if strings.Contains(out.String(), `"operation"`) {
		t.Fatalf("unexpected operation field when no Operation ID exists:\n%s", out.String())
	}

	out.Reset()
	_ = printRefusal(cmd, output.YAML, err)
	if strings.Contains(out.String(), "operation:") {
		t.Fatalf("unexpected operation field in YAML when no Operation ID exists:\n%s", out.String())
	}
}
