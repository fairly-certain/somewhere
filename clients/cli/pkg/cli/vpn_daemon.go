package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/spf13/cobra"
)

// vpnConnectCapability is the daemon's VPN connect Operation.
const vpnConnectCapability = capability.VpnConnectV1

// connectThroughDaemon is forge vpn connect: forged runs the connection as a
// vpn.connect.v1 Operation and asks for a fresh code as an interaction request, which this
// command answers. A connect already waiting for a code is answered rather than started
// again. The code comes from --code-stdin, --code-file or a hidden prompt on the
// terminal, after the request's purpose is shown, and goes once to forged in the answer,
// which forwards it to sw-vpnd; it is never written anywhere. --attempt answers only
// that attempt. The settled Operation's VPN status is the command's output.
func (v *vpnOptions) connectThroughDaemon(cmd *cobra.Command, daemon daemonPaths, source codeSource) (contract.VPNStatus, error) {
	ctx := cmd.Context()
	// A placement with no gateway is refused here, as every other vpn command refuses it;
	// forged registers no vpn.connect.v1 for it either.
	if err := v.validatePlacement(); err != nil {
		return contract.VPNStatus{}, err
	}
	access, err := daemon.open(cmd)
	if err != nil {
		return contract.VPNStatus{}, err
	}
	client := access.client
	authority, err := client.authority(ctx)
	if err != nil {
		return contract.VPNStatus{}, refusedAt(err)
	}
	var id string
	if row, found, err := client.pendingAsk(ctx, vpnConnectCapability); err != nil {
		return contract.VPNStatus{}, refusedAt(err)
	} else if found {
		id = row.Operation
	} else {
		key, err := newIntentKey()
		if err != nil {
			return contract.VPNStatus{}, err
		}
		op, _, _, err := access.submitRoot(ctx, vpnConnectCapability, key, false, map[string]any{})
		if holder, pending := pendingRefusal(err); pending {
			id = holder
		} else if err != nil {
			return contract.VPNStatus{}, refusedAt(err)
		} else {
			id = op.ID
		}
	}
	codes := 0
	settled, err := client.followAnsweringPlan(ctx, id, authority, nil, func(op contract.Operation, attempt string, interaction *contract.Interaction) error {
		if interaction == nil {
			return v.answerAsk(cmd, client, op, attempt, source)
		}
		if source.attempt != "" && source.attempt != attempt {
			return vpnFailure{contract.ErrorCodeAttemptSuperseded, errors.New("the code request has changed; check the status before sending another code"), nil}
		}
		if codes > 0 && (source.stdin || source.file != "") {
			return vpnFailure{contract.ErrorCodeAuthenticationFailed, errors.New("server requested another fresh code; run connect again"), nil}
		}
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "sw: %s\n", interaction.Purpose)
		code, err := readCode(cmd, source)
		if err != nil {
			return vpnFailure{contract.ErrorCodeCodeRequired, err, nil}
		}
		codes++
		err = client.answer(ctx, op.ID, attempt, map[string]any{"code": string(code)})
		clear(code)
		var refused *daemonRefusal
		if errors.As(err, &refused) && refused.detail.Code == contract.ErrorCodeAttemptSuperseded {
			return vpnFailure{contract.ErrorCodeAttemptSuperseded, errors.New("the code request has changed; check the status before sending another code"), nil}
		}
		return refusedAt(err)
	})
	if err != nil {
		return contract.VPNStatus{}, err
	}
	return vpnSettled(ctx, client, settled)
}

// connectProfileThroughDaemon connects one named multi-VPN profile via swd's
// vpn.profile.connect.v1 Operation, prompting privately for a one-shot 2FA code
// whenever the VPN driver asks for CodeEntry.
func (v *vpnOptions) connectProfileThroughDaemon(cmd *cobra.Command, daemon daemonPaths, profileID string, source codeSource) (vpnProfileRow, error) {
	ctx := cmd.Context()
	access, err := daemon.open(cmd)
	if err != nil {
		return vpnProfileRow{}, err
	}
	client := access.client
	authority, err := client.authority(ctx)
	if err != nil {
		return vpnProfileRow{}, refusedAt(err)
	}
	var id string
	if row, found, err := client.pendingAsk(ctx, capability.VpnProfileConnectV1); err != nil {
		return vpnProfileRow{}, refusedAt(err)
	} else if found && (profileID == "" || (row.Interaction != nil && row.Interaction.Subject == "vpn:"+profileID)) {
		id = row.Operation
	} else {
		key, err := newIntentKey()
		if err != nil {
			return vpnProfileRow{}, err
		}
		op, _, _, err := access.submitRoot(ctx, capability.VpnProfileConnectV1, key, false, map[string]any{"id": profileID})
		if holder, pending := pendingRefusal(err); pending {
			id = holder
		} else if err != nil {
			return vpnProfileRow{}, refusedAt(err)
		} else {
			id = op.ID
		}
	}
	codes := 0
	settled, err := client.followAnsweringPlan(ctx, id, authority, nil, func(op contract.Operation, attempt string, interaction *contract.Interaction) error {
		if interaction == nil {
			return v.answerAsk(cmd, client, op, attempt, source)
		}
		if source.attempt != "" && source.attempt != attempt {
			return vpnFailure{contract.ErrorCodeAttemptSuperseded, errors.New("the code request has changed; check the status before sending another code"), nil}
		}
		if codes > 0 && (source.stdin || source.file != "") {
			return vpnFailure{contract.ErrorCodeAuthenticationFailed, errors.New("server requested another fresh code; run connect again"), nil}
		}
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "sw: %s\n", interaction.Purpose)
		code, err := readCode(cmd, source)
		if err != nil {
			return vpnFailure{contract.ErrorCodeCodeRequired, err, nil}
		}
		codes++
		err = client.answer(ctx, op.ID, attempt, map[string]any{"code": string(code)})
		clear(code)
		var refused *daemonRefusal
		if errors.As(err, &refused) && refused.detail.Code == contract.ErrorCodeAttemptSuperseded {
			return vpnFailure{contract.ErrorCodeAttemptSuperseded, errors.New("the code request has changed; check the status before sending another code"), nil}
		}
		return refusedAt(err)
	})
	if err != nil {
		return vpnProfileRow{}, err
	}
	var out struct {
		Profile vpnProfileRow `json:"profile"`
	}
	if err := settledResult(settled, &out); err != nil {
		return vpnProfileRow{}, err
	}
	return out.Profile, nil
}

// answerAsk answers the Decision's ask a write by the person waits on, in the terminal;
// with the code on stdin no terminal can ask, so it stays pending.
func (v *vpnOptions) answerAsk(cmd *cobra.Command, client daemonClient, op contract.Operation, attempt string, source codeSource) error {
	if source.stdin {
		return errAskPending(op, attempt, hintContextFor(cmd, client))
	}
	return askInTerminal(cmd, client, op, attempt)
}

// vpnSettled is a settled vpn.connect.v1 Operation's VPN status, or the failure it ended
// with, carrying the contract code apps act on.
func vpnSettled(ctx context.Context, client daemonClient, op contract.Operation) (contract.VPNStatus, error) {
	op, _, err := client.hydrateOutputPointer(ctx, op)
	if err != nil && op.State == contract.OperationStateSucceeded {
		return contract.VPNStatus{}, err
	}
	var result struct {
		Machine json.RawMessage       `json:"machine"`
		Error   *contract.ErrorDetail `json:"error"`
	}
	if op.Result != nil {
		data, err := json.Marshal(*op.Result)
		if err != nil {
			return contract.VPNStatus{}, err
		}
		if err := json.Unmarshal(data, &result); err != nil {
			return contract.VPNStatus{}, err
		}
	}
	if op.State != contract.OperationStateSucceeded {
		if result.Error != nil {
			return contract.VPNStatus{}, vpnFailure{result.Error.Code, (&daemonRefusal{operation: op.ID, detail: *result.Error}).asCLIError(), nil}
		}
		return contract.VPNStatus{}, clierror.New("SW_OPERATION_"+strings.ToUpper(string(op.State)), fmt.Sprintf("%s ended %s", op.ID, op.State)).
			WithOperation(op.ID)
	}
	var status contract.VPNStatus
	if err := json.Unmarshal(result.Machine, &status); err != nil {
		return contract.VPNStatus{}, fmt.Errorf("%s succeeded with no VPN status: %w", op.ID, err)
	}
	return status, nil
}
