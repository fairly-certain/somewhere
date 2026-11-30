package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/internal/dashboard"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/role"
)

func executeGateway(t *testing.T, daemon *execFakeDaemon, args ...string) (string, string, error) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	command := NewRootCommand(Dependencies{
		In: strings.NewReader(""), Out: &stdout, ErrOut: &stderr,
		DaemonSocket: daemon.socket, IntentDir: daemon.intents,
		LoadConfig: func(config.Options) (config.Config, error) {
			return config.Config{Gateway: config.Gateway{MacSSHTarget: "mac", SocksPort: 1080}}, nil
		},
	})
	command.SetArgs(args)
	err := command.Execute()
	return stdout.String(), stderr.String(), err
}

func forwardStatus() gatewayStatus {
	return gatewayStatus{
		Mode:    gatewayModeForward,
		Direct:  gatewayProbes{},
		Forward: gatewayProbes{Database: true, Registry: true, Git: true},
		Running: true, SocksAddress: "10.232.1.1:1080", DatabaseAddress: "10.232.1.1:54321",
	}
}

func TestGatewayStatusRendersForwardModeTable(t *testing.T) {
	daemon := startExecFakeDaemon(t)
	s := forwardStatus()
	daemon.gatewayStatus = &s
	stdout, _, err := executeGateway(t, daemon, "gateway", "status", "--backend", "firecracker")
	if err != nil {
		t.Fatal(err)
	}
	expected := "mode: forward\n" +
		"direct:  database=false registry=false git=false\n" +
		"forward: database=true registry=true git=true (running=true socks=10.232.1.1:1080 external=false database=10.232.1.1:54321)\n"
	if stdout != expected {
		t.Fatalf("stdout=%q", stdout)
	}
	if strings.Join(daemon.gatewayCalls, ",") != "status" {
		t.Fatalf("calls=%v", daemon.gatewayCalls)
	}
}

func TestGatewayStatusDirectModeOmitsForwardLine(t *testing.T) {
	daemon := startExecFakeDaemon(t)
	s := gatewayStatus{Mode: gatewayModeDirect, Direct: gatewayProbes{Database: true, Registry: true, Git: true}}
	daemon.gatewayStatus = &s
	stdout, _, err := executeGateway(t, daemon, "gateway", "status", "--backend", "firecracker")
	if err != nil {
		t.Fatal(err)
	}
	if stdout != "mode: direct\ndirect:  database=true registry=true git=true\n" {
		t.Fatalf("stdout=%q", stdout)
	}
}

func TestGatewayStartAndStopStructuredOutput(t *testing.T) {
	for _, operation := range []string{"start", "stop"} {
		daemon := startExecFakeDaemon(t)
		s := forwardStatus()
		daemon.gatewayStatus = &s
		stdout, _, err := executeGateway(t, daemon, "gateway", operation, "--backend", "firecracker", "--output", "json")
		if err != nil {
			t.Fatalf("%s: %v", operation, err)
		}
		var status gatewayStatus
		if json.Unmarshal([]byte(stdout), &status) != nil || status.Mode != gatewayModeForward || status.SocksAddress != "10.232.1.1:1080" || !status.Forward.Git {
			t.Fatalf("%s: stdout=%q status=%+v", operation, stdout, status)
		}
		if strings.Join(daemon.gatewayCalls, ",") != operation {
			t.Fatalf("%s: calls=%v", operation, daemon.gatewayCalls)
		}
	}
}

func TestGatewayIsNotApplicableOnApple(t *testing.T) {
	for _, operation := range []string{"status", "start", "stop"} {
		daemon := startExecFakeDaemon(t)
		s := forwardStatus()
		daemon.gatewayStatus = &s
		_, _, err := executeGateway(t, daemon, "gateway", operation, "--backend", "apple")
		var typed *clierror.Error
		if !errors.As(err, &typed) || typed.Code != "SW_GATEWAY_NOT_APPLICABLE" || !strings.Contains(typed.Error(), "apple") {
			t.Fatalf("%s: err=%v", operation, err)
		}
		if len(daemon.gatewayCalls) != 0 {
			t.Fatalf("%s: gateway must not be called on apple: calls=%v", operation, daemon.gatewayCalls)
		}
	}
}

// The managed route is chosen by the kind's network constraint, not its name: a kind
// whose guests take the gateway keeps its route state in a directory named for it.
func TestTheGatewayIsChosenByTheKindsNetworkConstraint(t *testing.T) {
	for kind, want := range map[string]bool{backendFirecracker: true, backendApple: false, "unknown": false} {
		if gatewayApplies(kind) != want {
			t.Fatalf("%s: applies=%t want=%t", kind, gatewayApplies(kind), want)
		}
	}
	if gatewayStateDir("/h", backendFirecracker) != "/h/.local/state/somewhere/firecracker" || gatewayStateDir("/h", backendApple) != "/h/.local/state/somewhere" {
		t.Fatal("route state moved")
	}
}

func TestGatewayStatusDownIsAnErrorAfterRendering(t *testing.T) {
	down := gatewayStatus{Mode: gatewayModeDown}
	daemon := startExecFakeDaemon(t)
	daemon.gatewayStatus = &down
	stdout, _, err := executeGateway(t, daemon, "gateway", "status", "--backend", "firecracker")
	var typed *clierror.Error
	if !errors.As(err, &typed) || typed.Code != "SW_GATEWAY_DOWN" || !strings.Contains(typed.Hint, "ssh mac") {
		t.Fatalf("err=%v", err)
	}
	if !strings.HasPrefix(stdout, "mode: down\n") || !strings.Contains(stdout, "forward: database=false") {
		t.Fatalf("table output should still be rendered before the failure: %q", stdout)
	}

	daemon = startExecFakeDaemon(t)
	daemon.gatewayStatus = &down
	stdout, _, err = executeGateway(t, daemon, "gateway", "status", "--backend", "firecracker", "--output", "json")
	if !errors.As(err, &typed) || typed.Code != "SW_GATEWAY_DOWN" {
		t.Fatalf("err=%v", err)
	}
	var status gatewayStatus
	if json.Unmarshal([]byte(stdout), &status) != nil || status.Mode != gatewayModeDown {
		t.Fatalf("structured output should be a single document before the failure: %q", stdout)
	}
}

func TestGatewayStartErrorIsReturnedWithStructuredStatus(t *testing.T) {
	daemon := startExecFakeDaemon(t)
	reason := "SW_GATEWAY_START_FAILED"
	daemon.gatewayErr = &contract.ErrorDetail{Code: contract.ErrorCodeFailed, Reason: &reason, Message: "ssh master did not start"}
	stdout, _, err := executeGateway(t, daemon, "gateway", "start", "--backend", "firecracker", "--output", "yaml")
	var typed *clierror.Error
	if !errors.As(err, &typed) || typed.Code != "SW_GATEWAY_START_FAILED" {
		t.Fatalf("err=%v", err)
	}
	if !strings.Contains(stdout, "mode: down") {
		t.Fatalf("stdout=%q", stdout)
	}
}

func TestGatewayReadersUseTheSelectedProviderState(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	for relative, mode := range map[string]string{"gateway.json": "direct", "firecracker/gateway.json": "forward"} {
		target := filepath.Join(home, ".local", "state", "somewhere", relative)
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			t.Fatal(err)
		}
		data, err := json.Marshal(map[string]string{"mode": mode})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		provider, configured, want string
	}{
		{backendFirecracker, backendApple, "forward"},
	} {
		t.Run(tc.provider, func(t *testing.T) {
			cfg := config.Config{Backend: tc.configured}
			raw, err := os.ReadFile(filepath.Join(gatewayStateDir(home, tc.provider), "gateway.json"))
			var state struct {
				Mode string `json:"mode"`
			}
			if err != nil || json.Unmarshal(raw, &state) != nil || state.Mode != tc.want {
				t.Errorf("gateway state=%q err=%v want=%q", state.Mode, err, tc.want)
			}
			f := startExecFakeDaemon(t)
			f.hostRows = map[string]dashboard.FleetHost{"local": {Name: "lab", Backend: tc.provider, Gateway: tc.want}}
			var stdout bytes.Buffer
			doctor := newMachineDoctor(&globalOptions{format: output.JSON, config: cfg}, daemonPaths{socket: f.socket, intents: f.intents}, "test", role.Host)
			doctor.SetOut(&stdout)
			if err := doctor.Execute(); err != nil {
				t.Fatal(err)
			}
			var drift cliVersionDriftResult
			if err := json.Unmarshal(stdout.Bytes(), &drift); err != nil {
				t.Fatal(err)
			}
			if drift.Gateway != tc.want {
				t.Errorf("doctor gateway=%q want=%q", drift.Gateway, tc.want)
			}
		})
	}
}
