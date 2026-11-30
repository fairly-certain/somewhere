package runtimecli

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/machined"
)

// The network API calls a completed topology "topology-ready", while its
// resolver uses "ready". A build must reach guest admission for that pair.
func TestBaseBuildTargetAcceptsTheRuntimeNetworkReadinessContract(t *testing.T) {
	root, err := os.MkdirTemp("/tmp", "forge-build-")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(root) }()
	socket := filepath.Join(root, "api.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	id := strings.Repeat("a", 32)
	admitted := make(chan struct{}, 1)
	server := &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Sw-Runtime-Protocol", "1")
		switch r.URL.Path {
		case "/v1/status":
			_, _ = fmt.Fprint(w, `{"protocol":1,"capabilities":["machine-observations","guest-execution"]}`)
		case "/v1/observations":
			_, _ = fmt.Fprintf(w, `{"started_at":"2026-10-29T00:00:00Z","completed_at":"2026-10-29T00:00:01Z","machines":[{"machine":{"id":%q,"owner_uid":%d,"spec":{"purpose":"base-builder"}},"root_disk":{"stage":"ready"},"state":"running","control_ready":true}]}`, id, os.Getuid())
		case "/v1/network":
			_, _ = fmt.Fprint(w, `{"topology":{"id":"network","stage":"topology-ready","gateway":"172.31.240.1"},"resolver":{"stage":"ready","plan":{"network_id":"network","gateway":"172.31.240.1"}}}`)
		case "/v1/machines/" + id + "/guest-control":
			admitted <- struct{}{}
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = fmt.Fprint(w, `{"code":"test-stream-boundary","message":"guest admission reached"}`)
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			http.NotFound(w, r)
		}
	})}
	go func() { _ = server.Serve(listener) }()
	defer func() { _ = server.Close() }()
	client := machined.NewClient(socket)
	defer client.Close()
	_, _, err = runtimeBuildTarget(t.Context(), client, id)
	if err == nil || !strings.Contains(err.Error(), "test-stream-boundary") {
		t.Fatal("valid retained topology did not reach guest admission", err)
	}
	select {
	case <-admitted:
	default:
		t.Fatal("guest admission was not requested")
	}
}
