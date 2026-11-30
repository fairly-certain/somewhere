package cli

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract/problems"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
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
	var refused *daemonRefusal
	if errors.As(err, &refused) {
		return contract.ErrorResponse{ContractVersion: contract.ContractVersionV9, Error: refused.detail}
	}
	return contract.ErrorResponse{ContractVersion: contract.ContractVersionV9, Error: problems.Detail(err)}
}

type structuredErrorResponse struct {
	ContractVersion contract.ContractVersion `json:"contract_version" yaml:"contract_version"`
	Operation       string                   `json:"operation,omitempty" yaml:"operation,omitempty"`
	Error           contract.ErrorDetail     `json:"error" yaml:"error"`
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

func structuredError(err error) structuredErrorResponse {
	resp := contractError(err)
	return structuredErrorResponse{
		ContractVersion: resp.ContractVersion,
		Operation:       operationIDOf(err),
		Error:           resp.Error,
	}
}

func structuredVPNError(err error) structuredErrorResponse {
	resp := VPNErrorResponse(err)
	return structuredErrorResponse{
		ContractVersion: resp.ContractVersion,
		Operation:       operationIDOf(err),
		Error:           resp.Error,
	}
}

func encodeStructuredError(w io.Writer, format output.Format, resp structuredErrorResponse) error {
	if format == output.YAML {
		raw, err := json.Marshal(resp)
		if err != nil {
			return err
		}
		return encodeRaw(w, output.YAML, raw)
	}
	return output.Encode(w, format, resp)
}
