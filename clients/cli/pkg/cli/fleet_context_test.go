package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/internal/dashboard"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
)

func TestRequestHasContextSelectorPreventsConflictingHeader(t *testing.T) {
	if !requestHasContextSelector("/v1/views/machines?all_contexts=1") {
		t.Fatal("expected all_contexts=1 to be detected")
	}
	if !requestHasContextSelector("/v1/views/machines?max_age=0&context=vsware") {
		t.Fatal("expected context=vsware to be detected")
	}
	if requestHasContextSelector("/v1/views/machines?max_age=0") {
		t.Fatal("unexpected context selector on max_age=0")
	}
	if requestHasContextSelector("/v1/views/machines") {
		t.Fatal("unexpected context selector on bare path")
	}
}

func TestAllContextsMachinesAndIssuesFallbackAndHeaderHandling(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "swd.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer func() { _ = ln.Close() }()

	type seenReq struct {
		path      string
		ctxHeader string
	}
	var (
		mu       sync.Mutex
		requests []seenReq
		refuse   bool
	)

	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			requests = append(requests, seenReq{
				path:      r.URL.RequestURI(),
				ctxHeader: r.Header.Get(contextHTTPHeader),
			})
			shouldRefuse := refuse && r.URL.Query().Get("all_contexts") == "1"
			mu.Unlock()

			w.Header().Set("Content-Type", "application/json")
			if shouldRefuse {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"contract_version": contract.ContractVersionV9,
					"error": map[string]any{
						"code":    "failed",
						"reason":  "SW_REQUEST_CONTEXT",
						"message": "all_contexts unsupported",
					},
				})
				return
			}
			switch r.URL.Path {
			case "/v1/views/machines":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"contract_version": contract.ContractVersionV9,
					"view":             "machines",
					"cursor":           "dmn_01:1:1",
					"fold":             "sha256:0000000000000000000000000000000000000000000000000000000000000001",
					"coverage": []map[string]any{
						{"source": "firecracker", "status": "checked", "freshness": "current"},
					},
					"rows": []map[string]any{
						{
							"source":  "firecracker",
							"owner":   "dmn_01",
							"context": "default",
							"current": map[string]any{
								"host":              "dev-linux",
								"machine":           "firecracker/int-9709",
								"provider_instance": "firecracker",
								"observed":          "stopped",
								"context":           "default",
								"fleet": map[string]any{
									"name":     "int-9709",
									"provider": "firecracker",
									"state":    "stopped",
								},
							},
						},
						{
							"source":  "firecracker",
							"owner":   "dmn_01",
							"context": "vsware",
							"current": map[string]any{
								"host":              "dev-linux",
								"machine":           "firecracker/int-9758",
								"provider_instance": "firecracker",
								"observed":          "running",
								"context":           "vsware",
								"fleet": map[string]any{
									"name":     "int-9758",
									"provider": "firecracker",
									"state":    "running",
								},
							},
						},
					},
					"omissions": map[string]any{"rows": 0},
				})
			case "/v1/views/issues":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"contract_version": contract.ContractVersionV9,
					"view":             "issues",
					"cursor":           "dmn_01:1:1",
					"fold":             "sha256:0000000000000000000000000000000000000000000000000000000000000002",
					"rows": []map[string]any{
						{
							"id":       "machine:dev:int-9758:drift",
							"category": "drift",
							"severity": "warn",
							"host":     "dev-linux",
							"machine":  "firecracker/int-9758",
							"context":  "vsware",
							"title":    "firecracker/int-9758: version drift",
							"detail":   "guest behind host",
						},
					},
					"omissions": map[string]any{"rows": 0},
				})
			default:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"contract_version": contract.ContractVersionV9,
					"view":             strings.TrimPrefix(r.URL.Path, "/v1/views/"),
					"cursor":           "dmn_01:1:1",
					"fold":             "sha256:0000000000000000000000000000000000000000000000000000000000000003",
					"rows":             []any{},
					"omissions":        map[string]any{"rows": 0},
				})
			}
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close() }()

	// Even when client has active context "vsware", all_contexts=1 must NOT send X-Sw-Context.
	access := newDaemonAccess(sock, t.TempDir(), &bytes.Buffer{})
	access.contextName = "vsware"
	access.client = access.client.withContext("vsware")

	view, err := access.machinesWithOptions(context.Background(), fleetReadOptions{AllContexts: true})
	if err != nil {
		t.Fatalf("machinesWithOptions(all_contexts) failed: %v", err)
	}
	snap := view.snapshot("dev-linux", "0.1.0", time.Now())
	if len(snap.Hosts) != 1 || len(snap.Hosts[0].Machines) != 2 {
		t.Fatalf("expected 2 machines, got %+v", snap.Hosts)
	}
	if snap.Hosts[0].Machines[0].Context != "default" || snap.Hosts[0].Machines[1].Context != "vsware" {
		t.Fatalf("unexpected machine contexts: %+v", snap.Hosts[0].Machines)
	}

	issues, ok := access.fleetIssuesWithOptions(context.Background(), fleetReadOptions{AllContexts: true})
	if !ok || len(issues) != 1 || issues[0].Context != "vsware" {
		t.Fatalf("unexpected issues: ok=%v issues=%+v", ok, issues)
	}

	mu.Lock()
	for _, req := range requests {
		if strings.Contains(req.path, "all_contexts=1") && req.ctxHeader != "" {
			t.Errorf("request %s sent conflicting X-Sw-Context=%q", req.path, req.ctxHeader)
		}
	}
	// Now simulate an older daemon that refuses all_contexts=1 with SW_REQUEST_CONTEXT.
	refuse = true
	mu.Unlock()

	fallbackView, err := access.machinesWithOptions(context.Background(), fleetReadOptions{AllContexts: true})
	if err != nil {
		t.Fatalf("expected graceful fallback when older daemon refuses all_contexts=1, got: %v", err)
	}
	if len(fallbackView.rows) != 2 {
		t.Fatalf("expected fallback rows, got %d", len(fallbackView.rows))
	}

	// Verify dashboardActions.openAccess picks up ActionContextFrom(ctx).
	actions := dashboardActions{
		daemon:         daemonPaths{socket: sock, intents: t.TempDir()},
		report:         &bytes.Buffer{},
		localName:      "dev-linux",
		defaultContext: "default",
	}
	actAccess := actions.openAccess(dashboard.WithActionContext(context.Background(), "vsware"))
	if actAccess.contextName != "vsware" || actAccess.client.contextName != "vsware" {
		t.Fatalf("expected dashboardActions to bind context vsware, got %q / %q", actAccess.contextName, actAccess.client.contextName)
	}
}
