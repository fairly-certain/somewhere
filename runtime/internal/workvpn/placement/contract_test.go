package placement_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/cli"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract/contracttest"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/version"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn/gcp"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn/placement"
)

var updateSamples = flag.Bool("update-samples", false, "rewrite contract/samples from the Go mapping")

var contractDir = contracttest.Dir()

func sampleStatus(state, attempt, problem string, desired bool) workvpn.Status {
	return workvpn.Status{Protocol: workvpn.Protocol, State: state, AttemptID: attempt, Problem: problem, Desired: desired, WorkAccess: "not-verified"}
}

func TestVPNContractSamplesMatchTheGoMappingAndTheSchema(t *testing.T) {
	schemas := contracttest.Schemas(t)
	started := time.Date(2026, 10, 30, 12, 1, 0, 307097696, time.UTC)
	keyExpiry := time.Date(2027, 4, 27, 21, 5, 0, 0, time.UTC)
	older := version.Build{Version: "dev", Commit: "032321de4c2a1b0f6e9d8c7b6a5f4e3d2c1b0a99", Date: time.Date(2026, 10, 30, 23, 2, 0, 0, time.UTC)}
	newer := version.Build{Commit: "66f25ed9a1b2c3d4e5f60718293a4b5c6d7e8f90", Date: time.Date(2026, 10, 31, 0, 9, 0, 0, time.UTC)}
	daemon := workvpn.BuildContract(older)
	upgrade := func(offered, running version.Build, upgraded bool, reason string) contract.UpgradeResult {
		newer := offered.NewerThan(&running)
		r := contract.UpgradeResult{ContractVersion: contract.ContractVersionV9, Upgraded: upgraded, Newer: &newer, Offered: workvpn.BuildContract(offered), Reason: reason}
		run := workvpn.BuildContract(running)
		r.Running = &run
		return r
	}
	health := &workvpn.Health{
		Services: map[string]string{"sw-vpnd": "active", "tailscaled": "active"}, Tunnel: "up", VPNDNS: "ok",
		KeyExpiry: &keyExpiry,
		Daemon:    &daemon,
		Proxy: &workvpn.ProxyStats{Started: started, Proxied: 78, Failed: 1, Recent: []workvpn.ProxyFailure{
			{Time: started.Add(18 * time.Second), Host: "demo.app.staging-ns23.corp.example.com", Port: 443, Reason: "work DNS failed"},
		}},
	}
	running := gcp.Status{Project: "forge-work-vpn", Zone: "europe-west2-a", State: "RUNNING",
		Instance: &gcp.Instance{Status: "RUNNING", MachineType: "zones/europe-west2-a/machineTypes/e2-micro"},
		Disk:     &gcp.Disk{Name: "forge-work-vpn-boot", ID: "7022539709742980486"}}
	retained := gcp.Status{Project: "forge-work-vpn", Zone: "europe-west2-a", State: "disk-retained", Disk: running.Disk}
	connected := sampleStatus("connected", "", "", true)
	needsCode := sampleStatus("needs-code", "a1b2c3", "", true)

	gateway := func(s gcp.Status, vpn *workvpn.Status, h *workvpn.Health) contract.GatewayStatus {
		status := placement.RemoteStatus(s)
		status.VPN, status.Health = vpn, h
		out, err := placement.GatewayContract(status)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	vpn := func(s workvpn.Status) contract.VPNStatus {
		out, err := workvpn.VPNStatusContract(s)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	placementSample := func(name placement.Name, native *placement.Status) contract.VPNPlacement {
		out, err := placement.PlacementContract(name, native)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	samples := []struct {
		name, schema string
		value        any
	}{
		{"vpn-connected", "VPNStatus", vpn(connected)},
		{"vpn-needs-code", "VPNStatus", vpn(needsCode)},
		{"vpn-paused", "VPNStatus", vpn(sampleStatus("disconnected", "", "", false))},
		{"gateway-running", "GatewayStatus", gateway(running, &connected, health)},
		{"gateway-unreachable", "GatewayStatus", gateway(running, nil, nil)},
		{"gateway-disk-retained", "GatewayStatus", gateway(retained, nil, nil)},
		{"placement-remote", "VPNPlacement", placementSample(placement.Remote, nil)},
		{"placement-native-connected", "VPNPlacement", placementSample(placement.Native, &placement.Status{VPN: &connected, Health: &workvpn.Health{Services: map[string]string{"native-gateway": "active"}, Tunnel: "up", VPNDNS: "ok"}})},
		{"placement-native-stopped", "VPNPlacement", placementSample(placement.Native, &placement.Status{})},
		{"error-attempt-superseded", "ErrorResponse", func() contract.ErrorResponse {
			s := vpn(needsCode)
			return contract.ErrorResponse{
				ContractVersion: contract.ContractVersionV9,
				Error: contract.ErrorDetail{
					Code:    contract.ErrorCodeAttemptSuperseded,
					Message: "The code request has changed; check the status before sending another code.",
					VPN:     &s,
				},
			}
		}()},
		{"error-gateway-unreachable", "ErrorResponse", cli.VPNErrorResponse(workvpn.ErrGatewayUnreachable)},
		{"upgrade-replaced", "UpgradeResult", upgrade(newer, older, true, "The gateway's DNS, proxy and page now run the new daemon, and the work VPN stayed up. The VPN control service picks it up at its next restart, which needs a fresh code.")},
		{"rules", "HostnameRules", workvpn.RulesContract(workvpn.Rules{ProxyDomains: []string{"acme.example", "corp.example.com"}, DirectDomains: []string{"secure-access-office.tools.acme.example"}, DirectDNSServer: "1.1.1.1", Routes: []string{"10.101.134.75/32"}, SyntheticPrefix: "198.18.0.0/16", DNSAddress: "100.64.0.1"})},
		{"rules-added", "HostnameRules", func() contract.HostnameRules {
			out := workvpn.RulesContract(workvpn.Rules{ProxyDomains: []string{"example.com", "acme.example", "corp.example.com"}, DirectDomains: []string{"secure-access-office.tools.acme.example"}, DirectDNSServer: "1.1.1.1", Routes: []string{"10.101.134.75/32"}, SyntheticPrefix: "198.18.0.0/16", DNSAddress: "100.64.0.1"})
			step := workvpn.RuleAddedStep("example.com", "100.64.0.1")
			out.NextStep = &step
			return out
		}()},
		{"hostname-via-gateway", "HostnameCheck", workvpn.HostnameCheckContract(workvpn.HostnamePath{Host: "demo.app.staging-ns24.corp.example.com", Gateway: "100.64.0.1", Addresses: []string{"198.18.34.33"}, Guard: "present (corp.example.com)", Route: "utun4", HTTPS: "HTTP 200 from 198.18.34.33:443, certificate verified", Verdict: "via-gateway"})},
		{"hostname-not-protected", "HostnameCheck", workvpn.HostnameCheckContract(workvpn.HostnamePath{Host: "example.com", Gateway: "100.64.0.1", Addresses: []string{"104.20.23.154"}, Guard: "missing", Route: "en0", HTTPS: "HTTP 200 from 104.20.23.154:443, certificate verified", Verdict: "not-protected: system DNS returns addresses outside the gateway and work routes"})},
		{"upgrade-available", "UpgradeResult", upgrade(newer, older, false, "A newer gateway daemon is available.")},
		{"upgrade-kept", "UpgradeResult", upgrade(older, older, false, "The running gateway daemon is the same build or newer, so it was kept.")},
	}
	for _, sample := range samples {
		t.Run(sample.name, func(t *testing.T) {
			data, err := json.MarshalIndent(sample.value, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			data = append(data, '\n')
			contracttest.Check(t, schemas, sample.schema, data)
			path := filepath.Join(contractDir, "samples", sample.name+".json")
			if *updateSamples {
				if err := os.WriteFile(path, data, 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(want, data) {
				t.Fatalf("%s is stale; run go -C runtime test ./internal/workvpn/placement -run TestVPNContractSamples -update-samples\n%s", path, data)
			}
		})
	}
}

func TestVPNStatusContractRefusesAStateFromANewerGateway(t *testing.T) {
	_, err := workvpn.VPNStatusContract(sampleStatus("paused-by-admin", "", "", true))
	if !errors.Is(err, workvpn.ErrGatewayIncompatible) {
		t.Fatalf("err = %v", err)
	}
	if code := cli.VPNErrorResponse(err).Error.Code; code != contract.ErrorCodeGatewayIncompatible {
		t.Fatalf("code = %s", code)
	}
}

func TestVPNErrorsCarryTheirContractCode(t *testing.T) {
	for err, want := range map[error]contract.ErrorCode{
		workvpn.ErrGatewayUnreachable:    contract.ErrorCodeGatewayUnreachable,
		errors.New(workvpn.StaleAttempt): contract.ErrorCodeAttemptSuperseded,
		errors.New("anything else"):      contract.ErrorCodeFailed,
	} {
		if got := cli.VPNErrorResponse(err).Error.Code; got != want {
			t.Errorf("%v = %s, want %s", err, got, want)
		}
	}
}

func TestInfrastructureStatesAreForgesOwn(t *testing.T) {
	for provider, want := range map[string]contract.InfrastructureState{
		"RUNNING": contract.InfrastructureStateRunning, "TERMINATED": contract.InfrastructureStateStopped,
		"STAGING": contract.InfrastructureStateStarting, "STOPPING": contract.InfrastructureStateStopping,
		"absent": contract.InfrastructureStateAbsent, "disk-retained": contract.InfrastructureStateDiskRetained,
		"SOMETHING-NEW": contract.InfrastructureStateUnknown,
	} {
		if got := (gcp.Status{State: provider}).Infrastructure().State; got != want {
			t.Errorf("%s = %s, want %s", provider, got, want)
		}
	}
}
