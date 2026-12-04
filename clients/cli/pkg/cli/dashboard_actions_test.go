package cli

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/internal/dashboard"
)

// recordingFleet is the fleet service with its actions counted: the dashboard must not wake
// or sleep through it.
type recordingFleet struct {
	fakeFleetService
	acted *[]string
}

func (f recordingFleet) ActOn(ctx context.Context, host, machine, action string, pid int) (dashboard.ActionResult, error) {
	*f.acted = append(*f.acted, action+" "+host+"/"+machine)
	return f.fakeFleetService.ActOn(ctx, host, machine, action, pid)
}

// The dashboard's wake and sleep buttons send forged machine.start.v1 and machine.stop.v1
// Intents for the row its machines View names, with that row's resource Generation, and
// follow each to its settled result; the fleet service acts on nothing but a kill.
func TestTheDashboardWakesAndSleepsThroughTheDaemon(t *testing.T) {
	f := newFakeForged(t)
	var acted []string
	service := recordingFleet{fakeFleetService{snapshot: fleetSample()}, &acted}
	actions := dashboardActions{daemon: daemonPaths{socket: f.socket, intents: f.intents}, report: io.Discard, localName: "mac", kill: service}
	server, err := dashboard.New(dashboard.Options{Context: t.Context(), Fleet: service, Actions: actions})
	if err != nil {
		t.Fatal(err)
	}
	post := func(path string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:7070"+path, nil)
		request.Header.Set("X-Sw-Action", "1")
		response := httptest.NewRecorder()
		server.ServeHTTP(response, request)
		return response
	}
	for _, step := range []struct{ action, capability string }{{"wake", "machine.start.v1"}, {"sleep", "machine.stop.v1"}} {
		if response := post("/api/hosts/mac/machines/int-9313/" + step.action); response.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", step.action, response.Code, response.Body)
		}
		f.mu.Lock()
		var op *fleetOperation
		for _, recorded := range f.ops {
			if recorded.Capability == step.capability {
				op = &fleetOperation{capability: recorded.Capability, arguments: *recorded.Arguments, state: string(recorded.State)}
			}
		}
		f.mu.Unlock()
		if op == nil || op.arguments["machine"] != "apple/int-9313" || op.arguments["instance"] != "local" || op.arguments["resource_generation"] != float64(14) || op.state != "succeeded" {
			t.Fatalf("%s: the daemon holds %+v", step.action, op)
		}
	}
	if f.accepted != 2 || len(acted) != 0 {
		t.Fatalf("%d Intents accepted; the fleet service acted on %v", f.accepted, acted)
	}
	if response := post("/api/hosts/mac/machines/int-9313/kill/4242"); response.Code != http.StatusOK || len(acted) != 1 || acted[0] != "kill mac/int-9313" || f.accepted != 2 {
		t.Fatalf("a kill: %d, fleet service %v, %d Intents", response.Code, acted, f.accepted)
	}
}

// fleetOperation is what the test reads back of an Operation the fake daemon holds.
type fleetOperation struct {
	capability string
	arguments  map[string]any
	state      string
}

// The dashboard's fleet is the daemon's machines and hosts Views grouped into hosts, this
// host first; --local keeps this host only.
func TestTheDashboardReadsTheFleetFromTheDaemon(t *testing.T) {
	f := newFakeForged(t)
	reads := dashboardFleet{daemon: daemonPaths{socket: f.socket, intents: f.intents}, report: io.Discard, localName: "mac", version: "v0.32.0", now: time.Now}
	snapshot, err := reads.Snapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot.Hosts) != 2 || snapshot.Hosts[0].Name != "mac" || len(snapshot.Hosts[0].Machines) != 3 || snapshot.Hosts[0].Backend != "apple" ||
		snapshot.Hosts[1].Name != "maybe" || snapshot.Hosts[1].Error == "" {
		t.Fatalf("snapshot %+v", snapshot.Hosts)
	}
	reads.localOnly = true
	local, err := reads.Snapshot(t.Context())
	if err != nil || len(local.Hosts) != 1 || !local.Hosts[0].Local {
		t.Fatalf("--local: %+v %v", local.Hosts, err)
	}
}
