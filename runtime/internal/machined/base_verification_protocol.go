package machined

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
)

const baseVerificationCapability = "base-verification-reservations"

func (c *Client) verificationOperation(ctx context.Context, method, path string, body, result any) error {
	ctx, cancel := context.WithTimeout(ctx, launchTimeout)
	defer cancel()
	status, err := c.Status(ctx)
	if err != nil {
		return err
	}
	if !slices.Contains(status.Capabilities, baseVerificationCapability) {
		return errors.New("install a runtime supporting durable base verification reservations")
	}
	client := Client{http: c.http, socket: c.socket, trace: c.trace}
	longHTTP := *c.http
	longHTTP.Timeout = 0
	client.http = &longHTTP
	return client.request(ctx, method, path, body, result)
}
func (c *Client) BaseVerificationPlans(ctx context.Context) ([]BaseVerificationPlan, error) {
	var items []BaseVerificationPlan
	if err := c.verificationOperation(ctx, http.MethodGet, "/v1/base-verifications", nil, &items); err != nil {
		return nil, err
	}
	for _, p := range items {
		if validateVerificationPlan(p) != nil {
			return nil, ErrBaseVerification
		}
	}
	return items, nil
}
func (c *Client) BaseVerificationBoots(ctx context.Context) ([]BaseVerificationBoot, error) {
	var items []BaseVerificationBoot
	if err := c.verificationOperation(ctx, http.MethodGet, "/v1/base-verification-boots", nil, &items); err != nil {
		return nil, err
	}
	for _, b := range items {
		if validateVerificationBoot(b) != nil {
			return nil, ErrBaseVerification
		}
	}
	return items, nil
}
func (c *Client) PrepareBaseVerification(ctx context.Context, q BaseVerificationRequest) (BaseVerificationPlan, error) {
	var p BaseVerificationPlan
	if err := validateVerificationRequest(q); err != nil {
		return p, errors.Join(ErrBaseVerification, err)
	}
	if q.StorageLayoutID != "" {
		if err := c.requireCompleteVerification(ctx); err != nil {
			return p, err
		}
	}
	if q.Gate.Effective() == LocalGate {
		if err := c.requireLocalGate(ctx); err != nil {
			return p, err
		}
	}
	// A complete campaign request leaves the gate out, as runtimes before
	// gates existed expect; the runtime records the gate either way.
	wire := q
	if wire.Gate.Effective() == CompleteCampaignGate {
		wire.Gate = ""
	}
	if err := c.verificationOperation(ctx, http.MethodPost, "/v1/base-verifications", wire, &p); err != nil {
		return p, err
	}
	if validateVerificationPlan(p) != nil || p.RequestID != q.RequestID || !sameVerificationRequest(p, q) {
		return p, ErrBaseVerification
	}
	return p, nil
}
func (c *Client) ReserveBaseVerificationBoot(ctx context.Context, q BaseVerificationBootRequest) (BaseVerificationBoot, error) {
	var b BaseVerificationBoot
	if q.StorageLayoutID != "" {
		if err := c.requireCompleteVerification(ctx); err != nil {
			return b, err
		}
	}
	if !importIDPattern.MatchString(q.PlanID) || !importIDPattern.MatchString(q.MachineID) || !importIDPattern.MatchString(q.RequestID) {
		return b, ErrBaseVerification
	}
	id := q.PlanID
	q.PlanID = ""
	if err := c.verificationOperation(ctx, http.MethodPost, "/v1/base-verifications/"+id+"/boots", q, &b); err != nil {
		return b, err
	}
	if validateVerificationBoot(b) != nil || (q.StorageLayoutID != "") != (b.Storage != nil) || b.PlanID != id || b.Clone.Machine.ID != q.MachineID || b.RequestID != q.RequestID {
		return b, ErrBaseVerification
	}
	return b, nil
}
func (c *Client) AbandonBaseVerification(ctx context.Context, id string) (BaseVerificationPlan, error) {
	var p BaseVerificationPlan
	if !importIDPattern.MatchString(id) {
		return p, ErrBaseVerification
	}
	if err := c.verificationOperation(ctx, http.MethodPost, "/v1/base-verifications/"+id+"/abandon", struct{}{}, &p); err != nil {
		return p, err
	}
	if validateVerificationPlan(p) != nil || p.ID != id || p.Stage != "abandoned" {
		return p, ErrBaseVerification
	}
	return p, nil
}
func (c *Client) AbandonBaseVerificationBoot(ctx context.Context, id string) (BaseVerificationBoot, error) {
	var b BaseVerificationBoot
	if !importIDPattern.MatchString(id) {
		return b, ErrBaseVerification
	}
	if err := c.verificationOperation(ctx, http.MethodPost, "/v1/base-verification-boots/"+id+"/abandon", struct{}{}, &b); err != nil {
		return b, err
	}
	if validateVerificationBoot(b) != nil || b.ID != id || b.Stage != "abandoned" {
		return b, ErrBaseVerification
	}
	return b, nil
}

func (c *Client) requireCompleteVerification(ctx context.Context) error {
	s, err := c.Status(ctx)
	if err != nil {
		return err
	}
	if !slices.Contains(s.Capabilities, completeVerificationCapability) {
		return errors.New("install a runtime supporting complete application verification")
	}
	return c.requireCompleteCandidates(ctx)
}

// requireLocalGate refuses a local gate plan before a runtime that would read
// its one clone as an incomplete campaign.
func (c *Client) requireLocalGate(ctx context.Context) error {
	s, err := c.Status(ctx)
	if err != nil {
		return err
	}
	if !slices.Contains(s.Capabilities, LocalGateCapability) {
		return fmt.Errorf("installed runtime lacks %s; install a runtime supporting the one-clone local gate or verify with the complete campaign", LocalGateCapability)
	}
	return nil
}
func (c *Client) StartBaseVerificationClone(ctx context.Context, q BaseVerificationStartRequest) (LaunchAttempt, error) {
	return c.verificationClonePower(ctx, q, false)
}
func (c *Client) StopBaseVerificationClone(ctx context.Context, q BaseVerificationStartRequest) (LaunchAttempt, error) {
	return c.verificationClonePower(ctx, q, true)
}
func (c *Client) verificationClonePower(ctx context.Context, q BaseVerificationStartRequest, stop bool) (LaunchAttempt, error) {
	var a LaunchAttempt
	if !importIDPattern.MatchString(q.PlanID) || !importIDPattern.MatchString(q.MachineID) || !importIDPattern.MatchString(q.StorageLayoutID) {
		return a, ErrBaseVerification
	}
	if err := c.requireCompleteVerification(ctx); err != nil {
		return a, err
	}
	id := q.PlanID
	q.PlanID = ""
	path, stage, desired := "start-clone", "running", "running"
	if stop {
		path, stage, desired = "stop-clone", "stopped", "stopped"
	}
	if err := c.verificationOperation(ctx, http.MethodPost, "/v1/base-verifications/"+id+"/"+path, q, &a); err != nil {
		return a, err
	}
	if a.MachineID != q.MachineID || a.Stage != stage || a.Desired != desired || a.Mode != portableRestoreMode || a.Plan.Network != nil || a.Plan.StorageLayout == nil || a.Plan.Spec.Purpose != BaseVerificationPurpose {
		return a, ErrBaseVerification
	}
	return a, nil
}
