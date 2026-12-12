package cli

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestPeerPreviewPinsSelectedOwner(t *testing.T) {
	for _, tc := range []struct {
		name            string
		args            []string
		collide         bool
		missingEndpoint bool
	}{
		{"explicit host", []string{"open", "8080", "--machine", "dev", "--host", "linux"}, true, false},
		{"unique peer", []string{"machine", "url", "dev", "--port", "8080"}, false, false},
		{"no local fallback", []string{"open", "8080", "--machine", "dev"}, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fleet := newFakeForged(t)
			remote := fleet.rows[3]
			remote.Host, remote.Machine, remote.Observed = "linux", "firecracker/dev", "running"
			remote.Fleet.Name, remote.Fleet.State = "dev", "running"
			fleet.rows = []viewMachine{remote}
			if tc.collide {
				local := remote
				local.Host, local.Source, local.Owner = "mac", "local", fleet.authority
				fleet.rows = append(fleet.rows, local)
			}
			mux := http.NewServeMux()
			mux.Handle("/", fleet.handler())
			const url = "http://dev.linux.sw.localhost:8080/"
			mux.HandleFunc("POST /v1/preview/url", func(w http.ResponseWriter, r *http.Request) {
				var body struct {
					Machine  string `json:"machine"`
					Instance string `json:"instance"`
					Owner    string `json:"owner"`
					Port     int    `json:"port"`
				}
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil ||
					body.Owner != peerDaemon || body.Instance != "local" || body.Machine != "firecracker/dev" ||
					body.Port != 8080 || r.Header.Get(contextHTTPHeader) != "work" {
					t.Errorf("wrong target: %+v context=%q err=%v", body, r.Header.Get(contextHTTPHeader), err)
				}
				if tc.missingEndpoint {
					http.NotFound(w, r)
					return
				}
				fleet.write(w, http.StatusOK, map[string]any{"preview": map[string]any{"url": url, "machine": body.Machine, "port": body.Port}})
			})
			var out, stderr bytes.Buffer
			root := NewRootCommand(Dependencies{DaemonSocket: startFakeNetdUnixServer(t, mux), Out: &out, ErrOut: &stderr, IntentDir: fleet.intents})
			root.SetArgs(append([]string{"--context", "work"}, tc.args...))
			err := root.Execute()
			if tc.missingEndpoint {
				if err == nil || strings.Contains(out.String(), "sw.localhost") {
					t.Fatalf("unexpected fallback: %v %q", err, out.String())
				}
			} else if err != nil || strings.TrimSpace(out.String()) != url {
				t.Fatalf("got %q error=%v stderr=%s", out.String(), err, &stderr)
			}
		})
	}
}
