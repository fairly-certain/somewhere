package runtimecli

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn/gcp"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn/placement"
)

func TestAFailedCheckTakesTheLoginItsErrorNames(t *testing.T) {
	r := failed(gcp.ErrLoginRequired)
	if r.Holds || r.Fix == nil || r.Fix.Kind != kernel.ActionLogin || r.Fix.Account != "gcloud" {
		t.Fatalf("%+v %+v", r, r.Fix)
	}
	if r := failed(errors.New("no route")); r.Fix != nil || r.Detail != "No route." {
		t.Fatalf("%+v", r)
	}
}

func TestSetupFixesThenStopsAtTheFirstStepItCannotFix(t *testing.T) {
	installed := false
	steps := []setupStep{
		{name: "helper", check: func(context.Context) stepReading {
			return reading(installed, map[bool]string{true: "starts at boot", false: "not running"}[installed])
		},
			fix: func(context.Context) error { installed = true; return nil }},
		{name: "machine", check: func(context.Context) stepReading { return reading(false, "stopped") }, hint: "forge vpn up"},
		{name: "never", check: func(context.Context) stepReading {
			t.Error("checked a step after a failure")
			return holds("")
		}},
	}
	var out bytes.Buffer
	err := runSteps(context.Background(), &out, steps, true)
	if err == nil || !strings.Contains(err.Error(), "machine") {
		t.Fatalf("err = %v", err)
	}
	for _, want := range []string{"… helper: not running; fixing", "✓ helper: starts at boot", "✗ machine: stopped", "  fix: forge vpn up"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
}

func TestStatusListsEveryStepAndFixesNothing(t *testing.T) {
	steps := []setupStep{
		{name: "helper", check: func(context.Context) stepReading { return reading(false, "not running") },
			fix: func(context.Context) error { t.Error("status fixed a step"); return nil }, hint: "forge vpn setup"},
		{name: "split DNS", check: func(context.Context) stepReading { return reading(true, "work names go to 100.64.0.3") }},
	}
	var out bytes.Buffer
	if err := runSteps(context.Background(), &out, steps, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "✗ helper: not running\n  fix: forge vpn setup\n✓ split DNS") {
		t.Fatalf("output:\n%s", out.String())
	}

	failing := []setupStep{{name: "x", check: func(context.Context) stepReading { return reading(false, "no") }, fix: func(context.Context) error { return errors.New("sudo refused") }}}
	out.Reset()
	if err := runSteps(context.Background(), &out, failing, true); err == nil || !strings.Contains(out.String(), "✗ x: sudo refused") {
		t.Fatalf("a failed fix: %v\n%s", err, out.String())
	}
}

// joiningGateway answers at once and reports its DNS address only after it joins.
type joiningGateway struct {
	placement.Gateway
	joined *bool
}

func (g joiningGateway) Control(context.Context, workvpn.Request) (workvpn.Response, error) {
	return workvpn.Response{Status: workvpn.Status{State: "needs-code"}}, nil
}

func (g joiningGateway) Rules(context.Context, ...string) (workvpn.Rules, error) {
	if !*g.joined {
		return workvpn.Rules{}, nil
	}
	return workvpn.Rules{DNSAddress: "100.64.0.3"}, nil
}

func TestTheNativeGatewayIsReadyOnlyOnceItHasJoinedTheTailnet(t *testing.T) {
	joined := false
	gateway := joiningGateway{joined: &joined}
	if ready, detail := nativeGatewayReady(context.Background(), gateway); ready || !strings.Contains(detail, "permission prompt") {
		t.Fatalf("before joining: %v, %s", ready, detail)
	}
	joined = true
	if ready, detail := nativeGatewayReady(context.Background(), gateway); !ready || !strings.Contains(detail, "100.64.0.3") {
		t.Fatalf("after joining: %v, %s", ready, detail)
	}
}

func TestAgentProgramReadsTheFirstArgument(t *testing.T) {
	document := launchAgent{Label: nativeAgentLabel, Args: []string{"/Users/someone/.local/bin/forge", "vpn", "native", "run", "/s.json"}}.document("/tmp/x.log")
	if got := agentProgram(document); got != "/Users/someone/.local/bin/forge" {
		t.Fatalf("program %q", got)
	}
	if agentProgram("<plist/>") != "" {
		t.Fatal("a document without arguments named a program")
	}
}
