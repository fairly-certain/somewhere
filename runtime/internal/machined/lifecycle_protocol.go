package machined

import (
	"context"
	"errors"
	"net/http"
	"slices"
)

const lifecycleCapability = "bootstrap-canary-lifecycle"
const networkedCanaryCapability = "networked-canary-lifecycle"

type CanaryStartRequest struct {
	Network   bool   `json:"network,omitempty"`
	RequestID string `json:"request_id"`
}
type CanaryStopRequest struct {
	Force bool `json:"force"`
}

func (c *Client) Launches(ctx context.Context) ([]LaunchAttempt, error) {
	return c.readLaunchHistory(ctx)
}

func (c *Client) canaryOperation(ctx context.Context, id, action string, payload any) (LaunchAttempt, error) {
	if !importIDPattern.MatchString(id) {
		return LaunchAttempt{}, ErrMachineNotFound
	}
	ctx, cancel := context.WithTimeout(ctx, launchTimeout)
	defer cancel()
	status, err := c.Status(ctx)
	if err != nil {
		return LaunchAttempt{}, err
	}
	if !slices.Contains(status.Capabilities, lifecycleCapability) {
		return LaunchAttempt{}, errors.New("installed runtime does not support canary lifecycle; install a compatible management service")
	}
	if start, ok := payload.(CanaryStartRequest); ok && start.Network && !slices.Contains(status.Capabilities, networkedCanaryCapability) {
		return LaunchAttempt{}, errors.New("installed runtime does not support networked canaries; install a compatible management service")
	}
	longHTTP := *c.http
	longHTTP.Timeout = 0
	client := Client{http: &longHTTP, trace: c.trace}
	var attempt LaunchAttempt
	err = client.request(ctx, http.MethodPost, "/v1/machines/"+id+"/"+action, payload, &attempt)
	if err == nil && (attempt.MachineID != id || !importIDPattern.MatchString(attempt.ID) || attempt.Plan.ReviewID != attempt.ID || attempt.Mode != "bootstrap-canary") {
		return LaunchAttempt{}, errors.New("runtime returned an inconsistent canary operation")
	}
	if start, ok := payload.(CanaryStartRequest); err == nil && ok && (attempt.Plan.Network != nil) != start.Network {
		return LaunchAttempt{}, errors.New("runtime returned another canary network choice")
	}
	return attempt, err
}

func (c *Client) StartBootstrapCanary(ctx context.Context, id, requestID string, network bool) (LaunchAttempt, error) {
	return c.canaryOperation(ctx, id, "canary-start", CanaryStartRequest{RequestID: requestID, Network: network})
}
func (c *Client) StopBootstrapCanary(ctx context.Context, id string, force bool) (LaunchAttempt, error) {
	return c.canaryOperation(ctx, id, "canary-stop", CanaryStopRequest{Force: force})
}
