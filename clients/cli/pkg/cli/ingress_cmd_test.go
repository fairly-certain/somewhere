package cli

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
)

func TestProjectEndpointURLAndF201RemoteBlanking(t *testing.T) {
	localEP := ingressServiceEndpoint{
		Authority:       "workstation",
		Machine:         "int-9313",
		Service:         "frontend",
		Port:            30000,
		Protocol:        "http",
		PinnedLocalhost: true,
	}
	if got := projectEndpointURL(localEP, true); got != "http://int-9313.sw.localhost:30000/" {
		t.Fatalf("local projected URL = %q", got)
	}
	if got := projectMuxEndpointURL(localEP, 7480, true); got != "http://frontend--int-9313.sw.localhost:7480/" {
		t.Fatalf("local mux URL = %q", got)
	}
	if got := projectPinnedURL(localEP, true); got != "http://localhost:30000/" {
		t.Fatalf("local pinned URL = %q", got)
	}

	realmEP := localEP
	realmEP.Realm = "acme"
	realmEP.Protocol = "https"
	if got := projectEndpointURL(realmEP, true); got != "https://int-9313.acme.sw.localhost:30000/" {
		t.Fatalf("realm projected URL = %q", got)
	}
	if got := projectMuxEndpointURL(realmEP, 7480, true); got != "http://frontend--int-9313.acme.sw.localhost:7480/" {
		t.Fatalf("realm mux URL = %q", got)
	}

	// F201: an endpoint owned by another authority must never project a local `.localhost` URL.
	if got := projectEndpointURL(localEP, false); got != "" {
		t.Fatalf("remote endpoint projected local URL: %q", got)
	}
	if got := projectMuxEndpointURL(localEP, 7480, false); got != "" {
		t.Fatalf("remote endpoint projected mux URL: %q", got)
	}
	if got := projectPinnedURL(localEP, false); got != "" {
		t.Fatalf("remote endpoint projected localhost pin: %q", got)
	}
	if endpointIsLocal(ingressServiceEndpoint{Authority: "macbook"}, "workstation") {
		t.Fatalf("expected different authority to be treated as remote")
	}
	if !endpointIsLocal(ingressServiceEndpoint{Authority: "workstation"}, "workstation") {
		t.Fatalf("expected matching authority to be treated as local")
	}
}

func registerIngressCapabilities(t *testing.T, f *twelveVerbFakeDaemon) {
	t.Helper()
	// Loaded directly from checked-in families/ingress/tests/schemas.json by startTwelveVerbFakeDaemon.
	for _, capName := range []string{
		capability.IngressObserveV1,
		capability.IngressPinV1,
		capability.IngressUnpinV1,
		capability.IngressAttachV1,
		capability.IngressDetachV1,
	} {
		if _, ok := f.loadedSchemasByCap[capName]; !ok {
			t.Fatalf("expected %s in checked-in families/ingress/tests/schemas.json", capName)
		}
		f.enableCapability(capName)
	}
}

func TestIngressStatusRendersProjectedURLsPinsAndJSON(t *testing.T) {
	f := startTwelveVerbFakeDaemon(t)
	registerIngressCapabilities(t, f)
	f.opResult = map[string]any{
		"source":   "ingress",
		"serving":  true,
		"mux_port": 7480,
		"ports":    []int{3000, 30000},
		"pins": []map[string]any{
			{
				"port":               3000,
				"machine":            "int-9313",
				"machine_generation": "res_1:2",
				"pinned_at":          "2026-12-01T18:00:00Z",
				"stale":              false,
			},
			{
				"port":               8080,
				"machine":            "int-old",
				"machine_generation": "res_2:1",
				"pinned_at":          "2026-12-01T17:00:00Z",
				"stale":              true,
			},
		},
		"conflicts": []map[string]any{
			{"port": 5173, "error": "address already in use"},
		},
		"rows": []map[string]any{
			{
				"key":                "workstation/int-9313/web",
				"authority":          "workstation",
				"provider_instance":  "local",
				"machine":            "int-9313",
				"machine_generation": "res_1:2",
				"service":            "web",
				"port":               3000,
				"protocol":           "http",
				"host_rewrite":       "localhost",
				"state":              "running",
				"pinned_localhost":   true,
				"exposure":           "local-only",
			},
		},
	}

	stdout, _, err := f.run(nil, "ingress", "status", "--reread")
	if err != nil {
		t.Fatalf("ingress status --reread failed: %v", err)
	}
	if len(f.submitted) != 1 || f.submitted[0].Capability != capability.IngressObserveV1 {
		t.Fatalf("unexpected submitted intents: %+v", f.submitted)
	}
	if reread, _ := f.submitted[0].Arguments["reread"].(bool); !reread {
		t.Fatalf("expected reread=true, got %+v", f.submitted[0].Arguments)
	}
	for _, want := range []string{
		"Local ingress proxy: serving",
		"127.0.0.1:7480",
		"http://localhost:3000/",
		"http://int-9313.sw.localhost:3000/ (host=localhost)",
		"STALE (re-run sw ingress pin)",
		":5173  address already in use",
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("ingress status output missing %q:\n%s", want, stdout)
		}
	}

	jsonOut, _, err := f.run(nil, "admin", "ingress", "status", "-o", "json")
	if err != nil {
		t.Fatalf("admin ingress status -o json failed: %v", err)
	}
	var parsed ingressObserved
	if err := json.Unmarshal([]byte(jsonOut), &parsed); err != nil {
		t.Fatalf("invalid ingress status JSON: %v\n%s", err, jsonOut)
	}
	if !parsed.Serving || parsed.MuxPort == nil || *parsed.MuxPort != 7480 || len(parsed.Rows) != 1 {
		t.Fatalf("unexpected ingress status payload: %+v", parsed)
	}
}

func TestIngressListProjectsLocalEndpointsAndBlanksRemoteAuthorities(t *testing.T) {
	f := startTwelveVerbFakeDaemon(t)
	localName := localHostName(config.Config{})
	f.views["endpoints"] = []map[string]any{
		{"current": map[string]any{
			"key":               localName + "/int-1/frontend",
			"authority":         localName,
			"provider_instance": "local",
			"machine":           "int-1",
			"service":           "frontend",
			"port":              30000,
			"protocol":          "http",
			"state":             "running",
			"pinned_localhost":  false,
			"exposure":          "local-only",
		}},
		{"current": map[string]any{
			"key":               "remote-mac/int-2/frontend",
			"authority":         "remote-mac",
			"provider_instance": "local",
			"machine":           "int-2",
			"service":           "frontend",
			"port":              30000,
			"protocol":          "http",
			"state":             "running",
			"pinned_localhost":  true,
			"exposure":          "local-only",
		}},
	}

	stdout, _, err := f.run(nil, "ingress", "list")
	if err != nil {
		t.Fatalf("ingress list failed: %v", err)
	}
	if !strings.Contains(stdout, "http://int-1.sw.localhost:30000/") {
		t.Fatalf("local endpoint missing projected URL:\n%s", stdout)
	}
	if strings.Contains(stdout, "int-2.sw.localhost") || strings.Contains(stdout, "http://localhost:30000/") {
		t.Fatalf("remote endpoint leaked local .localhost URL (F201 regression):\n%s", stdout)
	}
	if !strings.Contains(stdout, "(remote: remote-mac)") {
		t.Fatalf("remote endpoint should show owning authority:\n%s", stdout)
	}

	jsonOut, _, err := f.run(nil, "ingress", "list", "--json")
	if err != nil {
		t.Fatalf("ingress list --json failed: %v", err)
	}
	var envelope struct {
		View string `json:"view"`
		Rows []struct {
			Current ingressServiceEndpoint `json:"current"`
		} `json:"rows"`
	}
	if err := json.Unmarshal([]byte(jsonOut), &envelope); err != nil {
		t.Fatalf("ingress list --json emitted invalid JSON: %v\n%s", err, jsonOut)
	}
	if envelope.View != "endpoints" || len(envelope.Rows) != 2 || envelope.Rows[0].Current.Machine != "int-1" || envelope.Rows[1].Current.Machine != "int-2" {
		t.Fatalf("unexpected ingress list --json payload: %+v\nraw:\n%s", envelope, jsonOut)
	}
}

func TestIngressPinAndUnpinCommands(t *testing.T) {
	f := startTwelveVerbFakeDaemon(t)
	registerIngressCapabilities(t, f)
	f.opResult = map[string]any{
		"pin": map[string]any{
			"port":               3000,
			"machine":            "int-9313",
			"machine_generation": "res_1:4",
			"pinned_at":          "2026-12-01T18:10:00Z",
		},
		"replaced_machine": "int-9000",
	}

	stdout, _, err := f.run(nil, "ingress", "pin", "int-9313", "--port", "3000", "--force")
	if err != nil {
		t.Fatalf("ingress pin failed: %v", err)
	}
	if len(f.submitted) != 1 || f.submitted[0].Capability != capability.IngressPinV1 {
		t.Fatalf("expected ingress.pin.v1, got %+v", f.submitted)
	}
	if f.submitted[0].Arguments["machine"] != "int-9313" || f.submitted[0].Arguments["port"] != float64(3000) || f.submitted[0].Arguments["force"] != true {
		t.Fatalf("unexpected pin args: %+v", f.submitted[0].Arguments)
	}
	if !strings.Contains(stdout, "http://localhost:3000/ -> int-9313 (generation res_1:4) [replaced int-9000]") {
		t.Fatalf("unexpected pin output: %q", stdout)
	}

	if _, _, err := f.run(nil, "ingress", "pin", "int-9313", "--port", "80"); err == nil {
		t.Fatalf("expected privileged port 80 to fail client-side validation")
	}

	f.opResult = map[string]any{
		"port":             3000,
		"removed":          true,
		"previous_machine": "int-9313",
	}
	unpinOut, _, err := f.run(nil, "ingress", "unpin", "--port", "3000")
	if err != nil {
		t.Fatalf("ingress unpin --port failed: %v", err)
	}
	if !strings.Contains(unpinOut, "unpinned http://localhost:3000/ (was int-9313)") {
		t.Fatalf("unexpected unpin output: %q", unpinOut)
	}

	posOut, _, err := f.run(nil, "ingress", "unpin", "3000")
	if err != nil {
		t.Fatalf("ingress unpin positional port failed: %v", err)
	}
	if !strings.Contains(posOut, "unpinned http://localhost:3000/") {
		t.Fatalf("unexpected positional unpin output: %q", posOut)
	}
	if len(f.submitted) != 3 || f.submitted[1].Capability != capability.IngressUnpinV1 || f.submitted[2].Capability != capability.IngressUnpinV1 {
		t.Fatalf("unexpected unpin intents: %+v", f.submitted)
	}
}

func TestIngressURLResolvesNamedServiceAndMux(t *testing.T) {
	f := startTwelveVerbFakeDaemon(t)
	localName := localHostName(config.Config{})
	f.views["endpoints"] = []map[string]any{
		{"current": map[string]any{
			"key":               localName + "/int-9313/frontend",
			"authority":         localName,
			"provider_instance": "local",
			"machine":           "int-9313",
			"service":           "frontend",
			"port":              30000,
			"protocol":          "http",
			"state":             "running",
		}},
		{"current": map[string]any{
			"key":               localName + "/int-9313/storybook",
			"authority":         localName,
			"provider_instance": "local",
			"machine":           "int-9313",
			"service":           "storybook",
			"port":              6006,
			"protocol":          "http",
			"state":             "running",
		}},
		{"current": map[string]any{
			"key":               "remote-mac/int-99/web",
			"authority":         "remote-mac",
			"provider_instance": "local",
			"machine":           "int-99",
			"service":           "web",
			"port":              3000,
			"protocol":          "http",
			"state":             "running",
		}},
	}

	got, _, err := f.run(nil, "ingress", "url", "int-9313", "storybook")
	if err != nil {
		t.Fatalf("ingress url named service failed: %v", err)
	}
	if strings.TrimSpace(got) != "http://int-9313.sw.localhost:6006/" {
		t.Fatalf("unexpected named service URL: %q", got)
	}

	muxGot, _, err := f.run(nil, "ingress", "url", "int-9313", "storybook", "--mux")
	if err != nil {
		t.Fatalf("ingress url --mux failed: %v", err)
	}
	if strings.TrimSpace(muxGot) != "http://storybook--int-9313.sw.localhost:7480/" {
		t.Fatalf("unexpected mux URL: %q", muxGot)
	}

	// Default with multiple services prefers frontend.
	defGot, _, err := f.run(nil, "ingress", "url", "int-9313")
	if err != nil {
		t.Fatalf("ingress url default failed: %v", err)
	}
	if strings.TrimSpace(defGot) != "http://int-9313.sw.localhost:30000/" {
		t.Fatalf("unexpected default URL: %q", defGot)
	}

	// Remote authority without peer ingress fails cleanly rather than emitting a broken .localhost URL.
	if _, _, err := f.run(nil, "ingress", "url", "int-99"); err == nil {
		t.Fatalf("expected remote endpoint without peer ingress to fail")
	}
}

func TestIngressProjectsEnrolledPeerEndpointsInListAndURL(t *testing.T) {
	f := startTwelveVerbFakeDaemon(t)
	localName := localHostName(config.Config{})
	f.views["peers"] = []map[string]any{
		{"daemon": "dmn_linux", "node": "linux-ws.tail.ts.net", "display_name": "linux-ws", "state": "enrolled"},
		{"daemon": "dmn_revoked", "node": "old-box.tail.ts.net", "display_name": "old-box", "state": "revoked"},
	}
	f.views["endpoints"] = []map[string]any{
		{"current": map[string]any{
			"key":               localName + "/int-1/frontend",
			"authority":         localName,
			"provider_instance": "local",
			"machine":           "int-1",
			"service":           "frontend",
			"port":              30000,
			"protocol":          "http",
			"state":             "running",
		}},
		{"current": map[string]any{
			"key":               "linux-ws/int-peer/frontend",
			"authority":         "linux-ws",
			"provider_instance": "local",
			"machine":           "int-peer",
			"service":           "frontend",
			"port":              30000,
			"protocol":          "http",
			"state":             "running",
		}},
		{"current": map[string]any{
			"key":               "old-box/int-revoked/frontend",
			"authority":         "old-box",
			"provider_instance": "local",
			"machine":           "int-revoked",
			"service":           "frontend",
			"port":              30000,
			"protocol":          "http",
			"state":             "running",
		}},
	}

	listOut, _, err := f.run(nil, "ingress", "list")
	if err != nil {
		t.Fatalf("ingress list failed: %v", err)
	}
	for _, want := range []string{
		"http://int-1.sw.localhost:30000/",
		"http://int-peer.linux-ws.sw.localhost:30000/",
		"(remote: old-box)",
	} {
		if !strings.Contains(listOut, want) {
			t.Fatalf("ingress list missing %q:\n%s", want, listOut)
		}
	}
	if strings.Contains(listOut, "int-revoked.old-box.sw.localhost") {
		t.Fatalf("revoked peer should not project a peer sw.localhost URL:\n%s", listOut)
	}

	peerURL, _, err := f.run(nil, "ingress", "url", "int-peer", "frontend")
	if err != nil {
		t.Fatalf("ingress url for enrolled peer failed: %v", err)
	}
	if strings.TrimSpace(peerURL) != "http://int-peer.linux-ws.sw.localhost:30000/" {
		t.Fatalf("unexpected peer URL: %q", peerURL)
	}

	peerMuxURL, _, err := f.run(nil, "ingress", "url", "int-peer", "frontend", "--mux")
	if err != nil {
		t.Fatalf("ingress url --mux for enrolled peer failed: %v", err)
	}
	if strings.TrimSpace(peerMuxURL) != "http://frontend--int-peer.linux-ws.sw.localhost:7480/" {
		t.Fatalf("unexpected peer mux URL: %q", peerMuxURL)
	}
	// Numeric fallback only when ep.Service is empty.
	fallbackEP := ingressServiceEndpoint{Machine: "int-peer", Port: 30000}
	if got := projectPeerMuxEndpointURL(fallbackEP, "linux-ws", 7480); got != "http://30000--int-peer.linux-ws.sw.localhost:7480/" {
		t.Fatalf("unexpected numeric fallback peer mux URL: %q", got)
	}
}

func TestIngressAttachDetachAndObservedStatus(t *testing.T) {
	f := startTwelveVerbFakeDaemon(t)
	registerIngressCapabilities(t, f)

	attachedEP := map[string]any{
		"key":               "workstation/_observed/tmux-app/web",
		"authority":         "workstation",
		"provider_instance": "_observed",
		"machine":           "tmux-app",
		"realm":             "team",
		"service":           "web",
		"port":              3000,
		"protocol":          "http",
		"host_rewrite":      "localhost",
		"state":             "observed",
		"incarnation":       "inc-1",
		"exposure":          "local-only",
		"observed":          true,
	}
	f.opResult = map[string]any{
		"endpoint":  attachedEP,
		"endpoints": []map[string]any{attachedEP},
		"mux_port":  7481,
	}

	stdout, _, err := f.run(
		nil,
		"ingress", "attach", "tmux-app", "web", "3000",
		"--host-rewrite", "localhost",
		"--incarnation", "inc-1",
		"--realm", "team",
	)
	if err != nil {
		t.Fatalf("ingress attach failed: %v", err)
	}
	if len(f.submitted) != 1 || f.submitted[0].Capability != capability.IngressAttachV1 {
		t.Fatalf("expected ingress.attach.v1, got %+v", f.submitted)
	}
	args := f.submitted[0].Arguments
	if args["machine"] != "tmux-app" || args["service"] != "web" || args["port"] != float64(3000) ||
		args["host_rewrite"] != "localhost" || args["incarnation"] != "inc-1" || args["realm"] != "team" {
		t.Fatalf("unexpected attach args: %+v", args)
	}
	for _, want := range []string{
		"http://web--tmux-app.team.sw.localhost:7481/",
		"127.0.0.1:3000",
		"[observed]",
		"(incarnation inc-1)",
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("ingress attach output missing %q:\n%s", want, stdout)
		}
	}

	jsonOut, _, err := f.run(nil, "ingress", "attach", "tmux-app", "web", "3000", "-o", "json")
	if err != nil {
		t.Fatalf("ingress attach -o json failed: %v", err)
	}
	var attachRes ingressAttachResult
	if err := json.Unmarshal([]byte(jsonOut), &attachRes); err != nil {
		t.Fatalf("invalid attach JSON: %v\n%s", err, jsonOut)
	}
	if !attachRes.Endpoint.Observed || attachRes.Endpoint.Incarnation != "inc-1" || attachRes.Endpoint.Port != 3000 {
		t.Fatalf("unexpected attach JSON payload: %+v", attachRes)
	}
	if attachRes.MuxPort == nil || *attachRes.MuxPort != 7481 {
		t.Fatalf("expected mux_port=7481, got %+v", attachRes.MuxPort)
	}

	// Absent mux_port warns explicitly rather than fabricating :7480.
	f.opResult = map[string]any{
		"endpoint":  attachedEP,
		"endpoints": []map[string]any{attachedEP},
	}
	noMuxOut, _, err := f.run(nil, "ingress", "attach", "tmux-app", "web", "3000")
	if err != nil {
		t.Fatalf("ingress attach without mux_port failed: %v", err)
	}
	if strings.Contains(noMuxOut, ":7480") || !strings.Contains(noMuxOut, "mux listener is unavailable") {
		t.Fatalf("expected warning without fake :7480, got: %q", noMuxOut)
	}

	// Client-side validation rejects invalid port, host-rewrite, machine, service (incl. "--"), realm, and empty incarnation.
	for _, badArgs := range [][]string{
		{"ingress", "attach", "tmux-app", "web", "80"},
		{"ingress", "attach", "tmux-app", "web", "3000", "--host-rewrite", "bogus"},
		{"ingress", "attach", "BAD_NAME", "web", "3000"},
		{"ingress", "attach", "tmux-app", "BadService", "3000"},
		{"ingress", "attach", "tmux-app", "web--api", "3000"},
		{"ingress", "attach", "tmux-app", "web", "3000", "--realm", "BAD_REALM"},
		{"ingress", "attach", "tmux-app", "web", "3000", "--incarnation", "   "},
	} {
		if _, _, err := f.run(nil, badArgs...); err == nil {
			t.Fatalf("expected validation error for %v", badArgs)
		}
	}

	// Detach when attached and when absent.
	f.opResult = map[string]any{
		"machine":   "tmux-app",
		"service":   "web",
		"detached":  true,
		"endpoints": []map[string]any{},
	}
	detachOut, _, err := f.run(nil, "ingress", "detach", "tmux-app", "web")
	if err != nil {
		t.Fatalf("ingress detach failed: %v", err)
	}
	if len(f.submitted) != 4 || f.submitted[3].Capability != capability.IngressDetachV1 {
		t.Fatalf("expected ingress.detach.v1, got %+v", f.submitted)
	}
	if f.submitted[3].Arguments["machine"] != "tmux-app" || f.submitted[3].Arguments["service"] != "web" {
		t.Fatalf("unexpected detach args: %+v", f.submitted[3].Arguments)
	}
	if !strings.Contains(detachOut, "detached web--tmux-app (process untouched)") {
		t.Fatalf("unexpected detach output: %q", detachOut)
	}

	f.opResult = map[string]any{
		"machine":   "tmux-app",
		"service":   "web",
		"detached":  false,
		"endpoints": []map[string]any{},
	}
	absentOut, _, err := f.run(nil, "ingress", "detach", "tmux-app", "web")
	if err != nil {
		t.Fatalf("ingress detach (absent) failed: %v", err)
	}
	if !strings.Contains(absentOut, "web--tmux-app was not attached") {
		t.Fatalf("unexpected absent detach output: %q", absentOut)
	}

	// Status table prefers mux URL for observed and hostdir endpoints and prints observed/incarnation.
	hostdirEP := map[string]any{
		"key":               "workstation/hostdir/fe-a@res-1:1/web",
		"authority":         "workstation",
		"provider_instance": "hostdir",
		"machine":           "fe-a",
		"service":           "web",
		"port":              4000,
		"protocol":          "http",
		"host_rewrite":      "localhost",
		"state":             "running",
		"exposure":          "local-only",
	}
	f.opResult = map[string]any{
		"source":   "ingress",
		"serving":  true,
		"mux_port": 7480,
		"ports":    []int{3000},
		"pins":     []map[string]any{},
		"rows":     []map[string]any{attachedEP, hostdirEP},
	}
	statusOut, _, err := f.run(nil, "ingress", "status")
	if err != nil {
		t.Fatalf("ingress status failed: %v", err)
	}
	for _, want := range []string{
		"observed",
		"incarnation=inc-1",
		"http://web--tmux-app.team.sw.localhost:7480/ (host=localhost)",
		"http://web--fe-a.sw.localhost:7480/ (host=localhost)",
	} {
		if !strings.Contains(statusOut, want) {
			t.Fatalf("ingress status output missing %q:\n%s", want, statusOut)
		}
	}
}

func mountFakeTailscaleStatus(f *twelveVerbFakeDaemon, handler func(w http.ResponseWriter)) {
	mux := f.server.Handler.(*http.ServeMux)
	mux.HandleFunc("GET /v1/host/tailscale/status", func(w http.ResponseWriter, _ *http.Request) {
		handler(w)
	})
}

func TestLocalTailscalePeerLabelEdgeCases(t *testing.T) {
	var (
		statusCode  int
		body        map[string]any
		waitForever bool
	)
	f := startTwelveVerbFakeDaemon(t)
	mux := f.server.Handler.(*http.ServeMux)
	mux.HandleFunc("GET /v1/host/tailscale/status", func(w http.ResponseWriter, r *http.Request) {
		if waitForever {
			<-r.Context().Done()
			return
		}
		f.writeJSON(w, statusCode, body)
	})
	client := newDaemonClient(f.socket)

	for _, tc := range []struct {
		name        string
		status      int
		body        map[string]any
		waitForever bool
		want        string
	}{
		{
			name:   "running with trailing dot and auth_url ignored",
			status: http.StatusOK,
			body: map[string]any{
				"backend_state": "Running",
				"dns_name":      "actuallymaybe-linux.taile1200.ts.net.",
				"auth_url":      "https://login.tailscale.com/secret",
			},
			want: "actuallymaybe-linux",
		},
		{
			name:   "case insensitive running and sanitized label",
			status: http.StatusOK,
			body: map[string]any{
				"backend_state": "running",
				"dns_name":      "My_Mac.tail123.ts.net",
			},
			want: "my-mac",
		},
		{
			name:   "stopped returns empty",
			status: http.StatusOK,
			body: map[string]any{
				"backend_state": "Stopped",
				"dns_name":      "actuallymaybe-linux.taile1200.ts.net.",
			},
			want: "",
		},
		{
			name:   "empty dns_name returns empty",
			status: http.StatusOK,
			body: map[string]any{
				"backend_state": "Running",
				"dns_name":      "",
			},
			want: "",
		},
		{
			name:   "delegated 403 returns empty silently",
			status: http.StatusForbidden,
			body:   map[string]any{"error": map[string]any{"code": "decision_denied", "reason": "SW_HOST_TAILSCALE_DELEGATION_FORBIDDEN", "message": "forbidden"}},
			want:   "",
		},
		{
			name:   "server error returns empty silently",
			status: http.StatusInternalServerError,
			body:   map[string]any{"error": "boom"},
			want:   "",
		},
		{
			name:        "timeout returns empty silently",
			status:      http.StatusOK,
			body:        map[string]any{"backend_state": "Running", "dns_name": "slow.ts.net."},
			waitForever: true,
			want:        "",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			statusCode = tc.status
			body = tc.body
			waitForever = tc.waitForever
			got := localTailscalePeerLabel(context.Background(), client)
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestIngressListMuxURLsAndTailscaleColumn(t *testing.T) {
	tsState := "Running"
	tsDNS := "actuallymaybe-linux.taile1200.ts.net."
	f := startTwelveVerbFakeDaemon(t)
	registerIngressCapabilities(t, f)
	mountFakeTailscaleStatus(f, func(w http.ResponseWriter) {
		f.writeJSON(w, http.StatusOK, map[string]any{
			"backend_state": tsState,
			"dns_name":      tsDNS,
			"auth_url":      "SECRET_MUST_NOT_LEAK",
		})
	})

	localName := localHostName(config.Config{})
	customMux := 7490
	f.views["peers"] = []map[string]any{
		{"daemon": "dmn_peer", "node": "macbook.taile1200.ts.net", "display_name": "macbook", "state": "enrolled"},
	}
	f.views["endpoints"] = []map[string]any{
		{"current": map[string]any{
			"key":               localName + "/_observed/fe-master/web",
			"authority":         localName,
			"provider_instance": "_observed",
			"machine":           "fe-master",
			"service":           "web",
			"port":              30000,
			"protocol":          "http",
			"host_rewrite":      "localhost",
			"state":             "observed",
			"observed":          true,
		}},
		{"current": map[string]any{
			"key":               localName + "/hostdir/docs/web",
			"authority":         localName,
			"provider_instance": "hostdir",
			"machine":           "docs",
			"service":           "web",
			"port":              4000,
			"protocol":          "http",
			"state":             "running",
			"mux_port":          customMux,
		}},
		{"current": map[string]any{
			"key":               "macbook/_observed/peer-app/api",
			"authority":         "macbook",
			"provider_instance": "_observed",
			"machine":           "peer-app",
			"service":           "api",
			"port":              8080,
			"protocol":          "http",
			"state":             "observed",
			"observed":          true,
		}},
	}

	outRunning, _, err := f.run(nil, "ingress", "list")
	if err != nil {
		t.Fatalf("ingress list (Tailscale Running) failed: %v", err)
	}
	if strings.Contains(outRunning, "SECRET_MUST_NOT_LEAK") {
		t.Fatalf("auth_url leaked into ingress list output:\n%s", outRunning)
	}
	for _, want := range []string{
		"TAILSCALE URL",
		"http://web--fe-master.sw.localhost:7480/ (host=localhost)",
		"http://web--fe-master.actuallymaybe-linux.sw.localhost:7480/",
		"http://web--docs.sw.localhost:7490/",
		"http://web--docs.actuallymaybe-linux.sw.localhost:7490/",
		"http://api--peer-app.macbook.sw.localhost:7480/",
	} {
		if !strings.Contains(outRunning, want) {
			t.Fatalf("ingress list (Tailscale Running) missing %q:\n%s", want, outRunning)
		}
	}
	// Remote row must display "-" in the TAILSCALE URL column rather than fabricating a local peer URL.
	for _, line := range strings.Split(outRunning, "\n") {
		if strings.Contains(line, "peer-app") && strings.Contains(line, "actuallymaybe-linux") {
			t.Fatalf("remote endpoint should not get local tailscale URL:\n%s", line)
		}
	}

	// sw ingress status also shows TAILSCALE URL column when Tailscale is Running.
	f.opResult = map[string]any{
		"source":   "ingress",
		"serving":  true,
		"mux_port": 7480,
		"ports":    []int{30000},
		"pins":     []map[string]any{},
		"rows": []map[string]any{
			{
				"key":               localName + "/_observed/fe-master/web",
				"authority":         localName,
				"provider_instance": "_observed",
				"machine":           "fe-master",
				"service":           "web",
				"port":              30000,
				"protocol":          "http",
				"state":             "observed",
				"observed":          true,
			},
		},
	}
	statusOut, _, err := f.run(nil, "ingress", "status")
	if err != nil {
		t.Fatalf("ingress status (Tailscale Running) failed: %v", err)
	}
	if !strings.Contains(statusOut, "TAILSCALE URL") || !strings.Contains(statusOut, "http://web--fe-master.actuallymaybe-linux.sw.localhost:7480/") {
		t.Fatalf("ingress status missing Tailscale URL column:\n%s", statusOut)
	}

	// Stopped Tailscale omits the TAILSCALE URL column while keeping mux URLs.
	tsState = "Stopped"
	outStopped, _, err := f.run(nil, "ingress", "list")
	if err != nil {
		t.Fatalf("ingress list (Tailscale Stopped) failed: %v", err)
	}
	if strings.Contains(outStopped, "TAILSCALE URL") {
		t.Fatalf("ingress list should omit TAILSCALE URL when Tailscale is Stopped:\n%s", outStopped)
	}
	for _, want := range []string{
		"http://web--fe-master.sw.localhost:7480/ (host=localhost)",
		"http://web--docs.sw.localhost:7490/",
		"http://api--peer-app.macbook.sw.localhost:7480/",
	} {
		if !strings.Contains(outStopped, want) {
			t.Fatalf("ingress list (Tailscale Stopped) missing %q:\n%s", want, outStopped)
		}
	}
}

func TestIngressAttachTailscaleAndDetachLine(t *testing.T) {
	tsState := "Running"
	f := startTwelveVerbFakeDaemon(t)
	registerIngressCapabilities(t, f)
	mountFakeTailscaleStatus(f, func(w http.ResponseWriter) {
		f.writeJSON(w, http.StatusOK, map[string]any{
			"backend_state": tsState,
			"dns_name":      "actuallymaybe-linux.taile1200.ts.net.",
			"auth_url":      "SECRET_MUST_NOT_LEAK",
		})
	})

	attachedEP := map[string]any{
		"key":               "workstation/_observed/tmux-app/web",
		"authority":         "workstation",
		"provider_instance": "_observed",
		"machine":           "tmux-app",
		"service":           "web",
		"port":              3000,
		"protocol":          "http",
		"state":             "observed",
		"incarnation":       "inc-1",
		"observed":          true,
	}
	f.opResult = map[string]any{
		"endpoint":  attachedEP,
		"endpoints": []map[string]any{attachedEP},
		"mux_port":  7481,
	}

	out, _, err := f.run(nil, "ingress", "attach", "tmux-app", "web", "3000")
	if err != nil {
		t.Fatalf("ingress attach failed: %v", err)
	}
	for _, want := range []string{
		"http://web--tmux-app.sw.localhost:7481/ -> 127.0.0.1:3000 [observed] (incarnation inc-1)",
		"Tailscale: http://web--tmux-app.actuallymaybe-linux.sw.localhost:7481/ (from enrolled peers)",
		"Detach:    sw ingress detach tmux-app web (port attachment only; leaves process running)",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("ingress attach output missing %q:\n%s", want, out)
		}
	}

	jsonOut, _, err := f.run(nil, "ingress", "attach", "tmux-app", "web", "3000", "-o", "json")
	if err != nil {
		t.Fatalf("ingress attach -o json failed: %v", err)
	}
	var res ingressAttachResult
	if err := json.Unmarshal([]byte(jsonOut), &res); err != nil {
		t.Fatalf("invalid attach JSON: %v\n%s", err, jsonOut)
	}
	if res.TailscaleURL != "http://web--tmux-app.actuallymaybe-linux.sw.localhost:7481/" {
		t.Fatalf("unexpected tailscale_url: %q", res.TailscaleURL)
	}

	tsState = "Stopped"
	outOff, _, err := f.run(nil, "ingress", "attach", "tmux-app", "web", "3000")
	if err != nil {
		t.Fatalf("ingress attach (Tailscale Stopped) failed: %v", err)
	}
	if strings.Contains(outOff, "Tailscale:") {
		t.Fatalf("should omit Tailscale line when Stopped:\n%s", outOff)
	}
	if !strings.Contains(outOff, "Detach:    sw ingress detach tmux-app web (port attachment only; leaves process running)") {
		t.Fatalf("missing Detach line when Stopped:\n%s", outOff)
	}
}

func TestIngressURLDefaultsToMuxAndTailscaleFlag(t *testing.T) {
	tsState := "Running"
	f := startTwelveVerbFakeDaemon(t)
	mountFakeTailscaleStatus(f, func(w http.ResponseWriter) {
		f.writeJSON(w, http.StatusOK, map[string]any{
			"backend_state": tsState,
			"dns_name":      "actuallymaybe-linux.taile1200.ts.net.",
		})
	})

	localName := localHostName(config.Config{})
	f.views["endpoints"] = []map[string]any{
		{"current": map[string]any{
			"key":               localName + "/_observed/fe-master/web",
			"authority":         localName,
			"provider_instance": "_observed",
			"machine":           "fe-master",
			"service":           "web",
			"port":              30000,
			"protocol":          "http",
			"state":             "observed",
			"observed":          true,
		}},
		{"current": map[string]any{
			"key":               localName + "/hostdir/docs/web",
			"authority":         localName,
			"provider_instance": "hostdir",
			"machine":           "docs",
			"service":           "web",
			"port":              4000,
			"protocol":          "http",
			"state":             "running",
			"mux_port":          7491,
		}},
	}

	gotObs, _, err := f.run(nil, "ingress", "url", "fe-master", "web")
	if err != nil {
		t.Fatalf("ingress url observed failed: %v", err)
	}
	if strings.TrimSpace(gotObs) != "http://web--fe-master.sw.localhost:7480/" {
		t.Fatalf("observed default URL = %q", gotObs)
	}

	gotHostdir, _, err := f.run(nil, "ingress", "url", "docs", "web")
	if err != nil {
		t.Fatalf("ingress url hostdir failed: %v", err)
	}
	if strings.TrimSpace(gotHostdir) != "http://web--docs.sw.localhost:7491/" {
		t.Fatalf("hostdir default URL = %q", gotHostdir)
	}

	gotOverride, _, err := f.run(nil, "ingress", "url", "docs", "web", "--mux-port", "7499")
	if err != nil {
		t.Fatalf("ingress url --mux-port failed: %v", err)
	}
	if strings.TrimSpace(gotOverride) != "http://web--docs.sw.localhost:7499/" {
		t.Fatalf("hostdir override mux-port URL = %q", gotOverride)
	}

	gotTS, _, err := f.run(nil, "ingress", "url", "fe-master", "web", "--tailscale")
	if err != nil {
		t.Fatalf("ingress url --tailscale failed: %v", err)
	}
	if strings.TrimSpace(gotTS) != "http://web--fe-master.actuallymaybe-linux.sw.localhost:7480/" {
		t.Fatalf("tailscale URL = %q", gotTS)
	}

	jsonOut, _, err := f.run(nil, "ingress", "url", "fe-master", "web", "-o", "json")
	if err != nil {
		t.Fatalf("ingress url -o json failed: %v", err)
	}
	var parsed ingressURLOutput
	if err := json.Unmarshal([]byte(jsonOut), &parsed); err != nil {
		t.Fatalf("invalid ingress url JSON: %v\n%s", err, jsonOut)
	}
	if parsed.URL != "http://web--fe-master.sw.localhost:7480/" || parsed.TailscaleURL != "http://web--fe-master.actuallymaybe-linux.sw.localhost:7480/" {
		t.Fatalf("unexpected ingress url JSON payload: %+v", parsed)
	}

	tsState = "Stopped"
	_, _, err = f.run(nil, "ingress", "url", "fe-master", "web", "--tailscale")
	if err == nil {
		t.Fatal("expected SW_TAILSCALE_UNAVAILABLE when Tailscale is Stopped")
	}
	var ce *clierror.Error
	if !errors.As(err, &ce) || ce.Code != "SW_TAILSCALE_UNAVAILABLE" {
		t.Fatalf("expected SW_TAILSCALE_UNAVAILABLE, got %v", err)
	}
}

func TestIngressDetachHintsForOtherServicesAndEnrolledHostdir(t *testing.T) {
	f := startTwelveVerbFakeDaemon(t)
	registerIngressCapabilities(t, f)
	localName := localHostName(config.Config{})

	f.views["endpoints"] = []map[string]any{
		{"current": map[string]any{
			"key":               localName + "/_observed/fe-master/api",
			"authority":         localName,
			"provider_instance": "_observed",
			"machine":           "fe-master",
			"service":           "api",
			"port":              4000,
			"protocol":          "http",
			"state":             "observed",
			"observed":          true,
		}},
	}
	f.opResult = map[string]any{
		"machine":   "fe-master",
		"service":   "web",
		"detached":  false,
		"endpoints": []map[string]any{},
	}

	outOther, _, err := f.run(nil, "ingress", "detach", "fe-master", "web")
	if err != nil {
		t.Fatalf("ingress detach (other service) failed: %v", err)
	}
	if !strings.Contains(outOther, "Hint: fe-master has attached service(s): api. Remove with: sw ingress detach fe-master api") {
		t.Fatalf("missing other-service hint:\n%s", outOther)
	}

	f.views["endpoints"] = []map[string]any{}
	f.views["machines"] = []map[string]any{
		{"current": map[string]any{
			"machine":           "hostdir/fe-dir",
			"provider_instance": "hostdir",
			"fleet": map[string]any{
				"name":     "fe-dir",
				"provider": "hostdir",
			},
		}},
	}
	f.opResult = map[string]any{
		"machine":   "fe-dir",
		"service":   "web",
		"detached":  false,
		"endpoints": []map[string]any{},
	}
	outHostdir, _, err := f.run(nil, "ingress", "detach", "fe-dir", "web")
	if err != nil {
		t.Fatalf("ingress detach (enrolled hostdir) failed: %v", err)
	}
	if !strings.Contains(outHostdir, "Hint: fe-dir is an enrolled hostdir folder, not an observed port attachment. Remove with: sw machine detach fe-dir") {
		t.Fatalf("missing hostdir hint:\n%s", outHostdir)
	}
}
