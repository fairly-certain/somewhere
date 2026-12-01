package cli

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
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
	if strings.TrimSpace(peerMuxURL) != "http://30000--int-peer.linux-ws.sw.localhost:7480/" {
		t.Fatalf("unexpected peer mux URL: %q", peerMuxURL)
	}
}
