package workvpn

import (
	"context"
	"errors"
	"io"
	"net/http"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
)

// contractAPI serves the app contract over the tailnet, from the same service calls as
// the CLI. Unlike forge vpn connect, ConnectVPN returns at once; clients poll GetVPNStatus.
type contractAPI struct{ w WebServer }

var _ contract.StrictServerInterface = contractAPI{}

// vpnFailure is a failed service call, ready to send as a contract error.
type vpnFailure struct {
	status int
	detail contract.ErrorDetail
}

func failure(status int, code contract.ErrorCode, message string) *vpnFailure {
	return &vpnFailure{status, contract.ErrorDetail{Code: code, Message: message}}
}

func (f *vpnFailure) response() contract.ErrorResponse {
	return contract.ErrorResponse{ContractVersion: contract.ContractVersionV9, Error: f.detail}
}

func writeContractError(rw http.ResponseWriter, status int, message string) {
	writeJSON(rw, status, (&vpnFailure{status, contract.ErrorDetail{Code: contract.ErrorCodeFailed, Message: message}}).response())
}

// control runs one service request and converts its status for the contract.
func (a contractAPI) control(ctx context.Context, request Request) (contract.VPNStatus, *vpnFailure) {
	request.Protocol = Protocol
	response, err := a.w.Control(ctx, request)
	switch {
	case err != nil:
		return contract.VPNStatus{}, failure(http.StatusServiceUnavailable, contract.ErrorCodeGatewayUnreachable, "the VPN service is not answering")
	case response.Error == StaleAttempt:
		f := failure(http.StatusConflict, contract.ErrorCodeAttemptSuperseded, "the code request has changed; check the status before sending another code")
		if status, convErr := VPNStatusContract(response.Status); convErr == nil {
			f.detail.VPN = &status
		}
		return contract.VPNStatus{}, f
	case response.Error != "":
		return contract.VPNStatus{}, failure(http.StatusBadGateway, contract.ErrorCodeFailed, response.Error)
	}
	status, err := VPNStatusContract(response.Status)
	if err != nil {
		return contract.VPNStatus{}, failure(http.StatusBadGateway, contract.ErrorCodeGatewayIncompatible, err.Error())
	}
	return status, nil
}

func (a contractAPI) GetVPNStatus(ctx context.Context, _ contract.GetVPNStatusRequestObject) (contract.GetVPNStatusResponseObject, error) {
	status, f := a.control(ctx, Request{Action: "status"})
	if f != nil {
		return contract.GetVPNStatusdefaultJSONResponse{Body: f.response(), StatusCode: f.status}, nil
	}
	return contract.GetVPNStatus200JSONResponse(status), nil
}

// ConnectVPN connects, or with a code answers a request: the given attempt, or else the
// current one. The code is passed straight to the service and never kept.
func (a contractAPI) ConnectVPN(ctx context.Context, request contract.ConnectVPNRequestObject) (contract.ConnectVPNResponseObject, error) {
	body := request.Body
	if body == nil || strings.TrimSpace(body.Code) == "" {
		status, f := a.control(ctx, Request{Action: "connect"})
		if f != nil {
			return contract.ConnectVPNdefaultJSONResponse{Body: f.response(), StatusCode: f.status}, nil
		}
		return contract.ConnectVPN200JSONResponse(status), nil
	}
	code := strings.TrimSpace(body.Code)
	body.Code = ""
	var attempt string
	if body.AttemptID != nil {
		attempt = *body.AttemptID
	} else if current, f := a.control(ctx, Request{Action: "status"}); f == nil && current.AttemptID != nil {
		attempt = *current.AttemptID
	}
	status, f := a.control(ctx, Request{Action: "code", AttemptID: attempt, Code: code})
	if f != nil {
		return contract.ConnectVPNdefaultJSONResponse{Body: f.response(), StatusCode: f.status}, nil
	}
	return contract.ConnectVPN200JSONResponse(status), nil
}

func (a contractAPI) DisconnectVPN(ctx context.Context, _ contract.DisconnectVPNRequestObject) (contract.DisconnectVPNResponseObject, error) {
	status, f := a.control(ctx, Request{Action: "disconnect"})
	if f != nil {
		return contract.DisconnectVPNdefaultJSONResponse{Body: f.response(), StatusCode: f.status}, nil
	}
	return contract.DisconnectVPN200JSONResponse(status), nil
}

// GetGatewayStatus describes the gateway from inside: its machine, the VPN and health.
func (a contractAPI) GetGatewayStatus(ctx context.Context, _ contract.GetGatewayStatusRequestObject) (contract.GetGatewayStatusResponseObject, error) {
	health := a.w.Health(ctx)
	out := contract.GatewayStatus{ContractVersion: contract.ContractVersionV9, Infrastructure: a.w.Infrastructure(ctx), Health: HealthContract(&health)}
	if status, f := a.control(ctx, Request{Action: "status"}); f == nil {
		out.VPN, out.VPNReachable = &status, true
	}
	return contract.GetGatewayStatus200JSONResponse(out), nil
}

const metadataURL = "http://169.254.169.254/computeMetadata/v1/"

// GCEInfrastructure reads the gateway's project, zone and machine type from the Google
// Cloud metadata server once. The metadata has no disk ID, so the disk is left out.
func GCEInfrastructure(client *http.Client) func(context.Context) contract.Infrastructure {
	var once sync.Once
	var cached contract.Infrastructure
	return func(ctx context.Context) contract.Infrastructure {
		once.Do(func() {
			ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
			defer cancel()
			cached = contract.Infrastructure{Provider: contract.InfrastructureProviderGcp, State: contract.InfrastructureStateRunning}
			cached.Project, _ = metadata(ctx, client, "project/project-id")
			zone, _ := metadata(ctx, client, "instance/zone")
			cached.Zone = path.Base(zone)
			if machine, err := metadata(ctx, client, "instance/machine-type"); err == nil {
				machine = path.Base(machine)
				cached.MachineType = &machine
			}
		})
		return cached
	}
}

func metadata(ctx context.Context, client *http.Client, key string) (string, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, metadataURL+key, nil)
	if err != nil {
		return "", err
	}
	request.Header.Set("Metadata-Flavor", "Google")
	response, err := client.Do(request)
	if err != nil {
		return "", err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return "", errors.New(response.Status)
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, 1024))
	return strings.TrimSpace(string(data)), err
}
