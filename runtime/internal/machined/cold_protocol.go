package machined

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"time"
)

const coldMachineCapability = "cold-machine-lifecycle"

type MachineStartRequest struct {
	RequestID string `json:"request_id"`
}

func (c *Client) coldMachineOperation(ctx context.Context, endpoint string, payload, result any, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	status, err := c.Status(ctx)
	if err != nil {
		return err
	}
	if !slices.Contains(status.Capabilities, coldMachineCapability) {
		return errors.New("installed runtime does not support cold machine lifecycle; install a compatible management service")
	}
	longHTTP := *c.http
	longHTTP.Timeout = 0
	stream := Client{http: &longHTTP, trace: c.trace}
	return stream.request(ctx, http.MethodPost, endpoint, payload, result)
}
func validColdLaunch(attempt LaunchAttempt, id string) bool {
	return importIDPattern.MatchString(id) && importIDPattern.MatchString(attempt.ID) && attempt.MachineID == id && attempt.Mode == machineMode && attempt.Plan.MachineID == id && attempt.Plan.ReviewID == attempt.ID
}
func (c *Client) CreateMachine(ctx context.Context, request DefineMachineRequest) (MachineBootReceipt, error) {
	var result MachineBootReceipt
	err := c.coldMachineOperation(ctx, "/v1/machines/create", request, &result, coldMachineTimeout)
	if err == nil && (result.Machine.Spec != request.Spec || result.Launch.Plan.Spec != request.Spec || result.Machine.RequestID != request.RequestID || !validColdLaunch(result.Launch, result.Machine.ID) || result.Launch.RequestID != request.RequestID || result.Launch.Plan.Network == nil || result.Launch.Stage != "running" || !result.Launch.Process.ControlReady) {
		return MachineBootReceipt{}, errors.New("runtime returned an inconsistent cold machine receipt")
	}
	return result, err
}
func (c *Client) StartMachine(ctx context.Context, id, requestID string) (LaunchAttempt, error) {
	if !importIDPattern.MatchString(id) {
		return LaunchAttempt{}, ErrMachineNotFound
	}
	var result LaunchAttempt
	err := c.coldMachineOperation(ctx, "/v1/machines/"+id+"/start", MachineStartRequest{RequestID: requestID}, &result, coldMachineTimeout)
	if err == nil && (!validColdLaunch(result, id) || result.Plan.Network == nil || result.Stage != "running" || !result.Process.ControlReady) {
		return LaunchAttempt{}, errors.New("runtime returned an inconsistent cold start receipt")
	}
	return result, err
}

// validStoppedLaunch also accepts a released builder, which launched in
// portable-restore mode for an operation that no longer owns it.
func validStoppedLaunch(attempt LaunchAttempt, id string) bool {
	if attempt.Mode == portableRestoreMode {
		attempt.Mode = machineMode
	}
	return validColdLaunch(attempt, id)
}

func (c *Client) StopMachine(ctx context.Context, id string, force bool) (MachineStopReceipt, error) {
	if !importIDPattern.MatchString(id) {
		return MachineStopReceipt{}, ErrMachineNotFound
	}
	var result MachineStopReceipt
	err := c.coldMachineOperation(ctx, "/v1/machines/"+id+"/stop", CanaryStopRequest{Force: force}, &result, launchTimeout)
	if err == nil && (result.MachineID != id || result.Launch != nil && (!validStoppedLaunch(*result.Launch, id) || !launchTerminal(result.Launch.Stage))) {
		return MachineStopReceipt{}, errors.New("runtime returned an inconsistent cold stop receipt")
	}
	return result, err
}
