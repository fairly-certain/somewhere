package machined

import (
	"net/http"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/runtime/internal/baseinputs"
)

func TestClientTracesEachRequestWithItsDurationAndRefusal(t *testing.T) {
	t.Parallel()
	r, _, _, _, _ := canaryRegistry(t)
	defer func() { _ = r.Close() }()
	client := registryTestClient(t, r)
	var traces []RequestTrace
	client.SetTrace(func(trace RequestTrace) { traces = append(traces, trace) })
	if _, err := client.Status(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := client.StopMachine(t.Context(), strings.Repeat("f", 32), false); err == nil {
		t.Fatal("an unknown machine stopped")
	}
	// The stop checks the runtime's capabilities first, on a long-request
	// client that keeps the trace.
	if len(traces) != 3 || traces[0].Method != http.MethodGet || traces[0].Endpoint != "/v1/status" || traces[0].Err != nil || traces[0].Took <= 0 {
		t.Fatalf("status trace %+v", traces)
	}
	if stop := traces[2]; stop.Method != http.MethodPost || stop.Endpoint != "/v1/machines/"+strings.Repeat("f", 32)+"/stop" || stop.Err == nil {
		t.Fatalf("refused stop trace %+v", stop)
	}
}

func TestGuestPhaseLinesSurviveSplitWritesAndProvisioningOutput(t *testing.T) {
	t.Parallel()
	phases := &guestPhaseLines{}
	for _, part := range []string{"apt output\n" + baseinputs.PhasePrefix + "verify comp", "anion and inputs took 1.2s\nnoise ", "line\n", baseinputs.PhasePrefix + "provision.sh base took 5m20s\n"} {
		if _, err := phases.Write([]byte(part)); err != nil {
			t.Fatal(err)
		}
	}
	if got := phases.String(); got != "verify companion and inputs took 1.2s; provision.sh base took 5m20s" {
		t.Fatalf("phases %q", got)
	}
}
