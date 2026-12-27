package cli

import (
	"errors"
	"io"
	"os"
	"regexp"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract/problems"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

const maxCode = 130

// vpnFailure is a VPN command error with the contract code an app acts on.
type vpnFailure struct {
	code contract.ErrorCode
	err  error
	vpn  *contract.VPNStatus
}

func (f vpnFailure) Error() string { return f.err.Error() }
func (f vpnFailure) Unwrap() error { return f.err }

// VPNErrorResponse describes err for apps. Messages are Forge's own and never contain codes.
func VPNErrorResponse(err error) contract.ErrorResponse {
	detail := problems.Detail(err)
	var failure vpnFailure
	lower := strings.ToLower(err.Error())
	switch {
	case errors.As(err, &failure):
		detail.Code = failure.code
		if failure.vpn != nil {
			status := *failure.vpn
			detail.VPN = &status
		}
	case strings.Contains(lower, "gateway control unreachable") || strings.Contains(lower, "gateway is unreachable"):
		detail.Code = contract.ErrorCodeGatewayUnreachable
	case strings.Contains(lower, "gateway control requires a compatible ") || strings.Contains(lower, "gateway protocol") || strings.Contains(lower, "gateway incompatible"):
		detail.Code = contract.ErrorCodeGatewayIncompatible
	case strings.Contains(lower, "authentication request is stale") || err.Error() == "stale-attempt":
		detail.Code = contract.ErrorCodeAttemptSuperseded
	}
	return contract.ErrorResponse{ContractVersion: contract.ContractVersionV9, Error: detail}
}

func readCodeStdin(in io.Reader) ([]byte, error) {
	if file, ok := in.(*os.File); ok && term.IsTerminal(int(file.Fd())) {
		return nil, errors.New("--code-stdin needs the code piped in; in a terminal, run connect without it for a hidden prompt")
	}
	data, err := io.ReadAll(io.LimitReader(in, maxCode+1))
	if err != nil {
		return nil, err
	}
	code := trimLineEnd(data)
	if len(code) == 0 || len(code) > 128 || len(data) > maxCode {
		clear(data)
		return nil, errors.New("--code-stdin needs one code of at most 128 characters")
	}
	return code, nil
}

func trimLineEnd(data []byte) []byte {
	for len(data) > 0 && (data[len(data)-1] == '\n' || data[len(data)-1] == '\r') {
		data = data[:len(data)-1]
	}
	return data
}

func contractError(err error) contract.ErrorResponse {
	var cliErr *clierror.Error
	hasCLIErr := errors.As(err, &cliErr)
	var refused *daemonRefusal
	if errors.As(err, &refused) {
		detail := refused.detail
		if hasCLIErr {
			if (detail.Reason == nil || *detail.Reason == "") && cliErr.Code != "" {
				code := cliErr.Code
				detail.Reason = &code
			}
			if cliErr.Hint != "" {
				hint := cliErr.Hint
				detail.Hint = &hint
			}
		}
		return contract.ErrorResponse{ContractVersion: contract.ContractVersionV9, Error: detail}
	}
	detail := problems.Detail(err)
	if hasCLIErr {
		if (detail.Reason == nil || *detail.Reason == "") && cliErr.Code != "" {
			code := cliErr.Code
			detail.Reason = &code
		}
		if cliErr.Hint != "" && (detail.Hint == nil || *detail.Hint == "") {
			hint := cliErr.Hint
			detail.Hint = &hint
		}
	}
	return contract.ErrorResponse{ContractVersion: contract.ContractVersionV9, Error: detail}
}

type structuredErrorResponse struct {
	ContractVersion contract.ContractVersion `json:"contract_version" yaml:"contract_version"`
	Operation       string                   `json:"operation,omitempty" yaml:"operation,omitempty"`
	Retryable       bool                     `json:"retryable" yaml:"retryable"`
	NextCommand     string                   `json:"next_command,omitempty" yaml:"next_command,omitempty"`
	Details         any                      `json:"details,omitempty" yaml:"details,omitempty"`
	Error           contract.ErrorDetail     `json:"error" yaml:"error"`
}

var hintCommandPattern = regexp.MustCompile("`(sw [^`]+)`|'(sw [^']+)'")

func extractNextCommandFromHint(hint string) string {
	if strings.TrimSpace(hint) == "" {
		return ""
	}
	matches := hintCommandPattern.FindAllStringSubmatch(hint, -1)
	if len(matches) == 0 {
		return ""
	}
	firstAny := ""
	for _, m := range matches {
		cmd := strings.TrimSpace(cmpOr(m[1], m[2]))
		if cmd == "" {
			continue
		}
		if firstAny == "" {
			firstAny = cmd
		}
		if !strings.Contains(cmd, "<") && !strings.Contains(cmd, "...") {
			return cmd
		}
	}
	return firstAny
}

func nextCommandOf(err error, detail contract.ErrorDetail) string {
	var cliErr *clierror.Error
	if errors.As(err, &cliErr) {
		if cmd := strings.TrimSpace(cliErr.NextCommand); cmd != "" {
			return cmd
		}
		if cmd := extractNextCommandFromHint(cliErr.Hint); cmd != "" {
			return cmd
		}
	}
	if detail.Hint != nil {
		if cmd := extractNextCommandFromHint(*detail.Hint); cmd != "" {
			return cmd
		}
	}
	return ""
}

func operationIDOf(err error) string {
	if opID := clierror.OperationID(err); opID != "" {
		return opID
	}
	var refused *daemonRefusal
	if errors.As(err, &refused) {
		return refused.operationID()
	}
	return ""
}

func retryableOf(err error, detail contract.ErrorDetail) bool {
	var refused *daemonRefusal
	if errors.As(err, &refused) && refused.retryable {
		return true
	}
	var kErr *kernel.Error
	if errors.As(err, &kErr) && kErr.Retryable {
		return true
	}
	switch detail.Code {
	case contract.ErrorCodeAuthorityUnavailable,
		contract.ErrorCodeTimeout,
		contract.ErrorCodeGatewayUnreachable,
		contract.ErrorCodeLeaseHeld,
		contract.ErrorCodeWhenBusyRejected:
		return true
	case contract.ErrorCodeAttemptSuperseded,
		contract.ErrorCodeAuthenticationFailed,
		contract.ErrorCodeBudgetExceeded,
		contract.ErrorCodeCapabilityUnsupported,
		contract.ErrorCodeCodeRequired,
		contract.ErrorCodeDecisionDenied,
		contract.ErrorCodeDecisionPending,
		contract.ErrorCodeDelegationExpired,
		contract.ErrorCodeDuplicateIdentity,
		contract.ErrorCodeFailed,
		contract.ErrorCodeGatewayIncompatible,
		contract.ErrorCodeIntentConflict,
		contract.ErrorCodeNoCompensation,
		contract.ErrorCodeOutcomeUnknown,
		contract.ErrorCodeRestartLimit,
		contract.ErrorCodeStaleGeneration,
		contract.ErrorCodeUnknownCapability:
		// Non-retryable contract codes fall through to CLI code inspection.
	}
	var cliErr *clierror.Error
	if errors.As(err, &cliErr) {
		switch cliErr.Code {
		case "SW_DAEMON_UNAVAILABLE",
			"SW_DAEMON_RESTARTING",
			"SW_VIEW_MOVING",
			"SW_OUTPUT_OWNER_UNAVAILABLE",
			"SW_TIMEOUT":
			return true
		}
	}
	return false
}

func structuredError(err error) structuredErrorResponse {
	resp := contractError(err)
	var details any
	var cliErr *clierror.Error
	if errors.As(err, &cliErr) && cliErr.Details != nil {
		details = cliErr.Details
	}
	return structuredErrorResponse{
		ContractVersion: resp.ContractVersion,
		Operation:       operationIDOf(err),
		Retryable:       retryableOf(err, resp.Error),
		NextCommand:     nextCommandOf(err, resp.Error),
		Details:         details,
		Error:           resp.Error,
	}
}

func structuredErrorWithFallback(cmd *cobra.Command, err error) structuredErrorResponse {
	resp := structuredError(err)
	if resp.NextCommand == "" && cmd != nil {
		if cmdPath := strings.TrimSpace(cmd.CommandPath()); cmdPath != "" {
			resp.NextCommand = cmdPath + " --help"
		}
	}
	return resp
}
