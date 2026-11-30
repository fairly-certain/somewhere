package gates_test

// The Docker kind as a provider bundle (provider-kinds-k2.md, phase 3): forged-harness has no
// Docker kind compiled in, and an instance of the kind is served by the installed bundle's
// process. The gate serves a fake engine on a Unix socket that answers as the exchanges
// recorded in providers/compute/docker/testdata/engine do, configures one docker instance on
// it, and reads the machine the engine holds in the machines View: the daemon made every
// exchange the process asked for over deps.http. It needs no Docker engine, so it runs in
// make swd-rust.

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/testutil/wait"
	"github.com/fairly-certain/somewhere/tools/internal/gates"
)

// recordedBody is the body of the engine's answer recorded under name.
func recordedBody(t *testing.T, name string) json.RawMessage {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "providers", "compute", "docker", "testdata", "engine", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var exchange struct {
		Response struct {
			Body json.RawMessage `json:"body"`
		} `json:"response"`
	}
	if err := json.Unmarshal(data, &exchange); err != nil {
		t.Fatal(err)
	}
	return exchange.Response.Body
}

// servedRequests is what the fake engine served, in order.
type servedRequests struct {
	mu   sync.Mutex
	seen []string
}

func (s *servedRequests) add(request string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seen = append(s.seen, request)
}

func (s *servedRequests) list() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.seen...)
}

// fakeEngine serves the recorded version, the recorded listing of the instance recording's
// one container and its inspection, on a Unix socket under a short directory, and answers
// every other request 404. It records each request it served.
func fakeEngine(t *testing.T) (string, *servedRequests) {
	t.Helper()
	dir := gates.ShortDir(t, "fe")
	socket := filepath.Join(dir, "e.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	version, listing, inspect := recordedBody(t, "version"), recordedBody(t, "containers-ours"), recordedBody(t, "inspect-running")
	served := &servedRequests{}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		served.add(r.Method + " " + r.URL.Path)
		w.Header().Set("Api-Version", "1.56")
		w.Header().Set("Content-Type", "application/json")
		path := r.URL.Path
		switch {
		case path == "/version":
			_, _ = w.Write(version)
		case path == "/v1.56/containers/json":
			_, _ = w.Write(listing)
		case strings.HasPrefix(path, "/v1.56/containers/") && strings.HasSuffix(path, "/json"):
			_, _ = w.Write(inspect)
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = fmt.Fprintf(w, `{"message": "the fake engine serves no %s"}`, path)
		}
	})
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })
	return socket, served
}

func TestADockerInstanceServedByItsBundleListsItsMachines(t *testing.T) {
	gates.Binary(t, "SOMEWHERE_DOCKER_BUNDLE")
	socket, served := fakeEngine(t)
	config := `fleet:
  local_name: gate
instances:
  - id: recording
    kind: docker
    configuration:
      socket: ` + socket + `
      image: busybox@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec
      prefix: forge-docker-test-
`
	h := gates.Start(t, gates.Options{Config: config, DockerBundle: true})
	var status int
	var data []byte
	var err error
	if !wait.ForEvery(60*time.Second, 200*time.Millisecond, func() bool {
		status, data, err = h.Do(http.MethodGet, "/v1/views/machines", nil)
		var view struct {
			Rows []map[string]any `json:"rows"`
		}
		if err != nil || status != http.StatusOK || json.Unmarshal(data, &view) != nil {
			return false
		}
		for _, row := range view.Rows {
			current, _ := row["current"].(map[string]any)
			if fmt.Sprint(current["machine"]) == "docker/rec" && fmt.Sprint(current["provider_instance"]) == "recording" {
				t.Logf("the bundle served the machine through the daemon: %v; the engine served %v", current["observed"], served.list())
				return true
			}
		}
		return false
	}) {
		t.Fatalf("the machines View never listed docker/rec of the recording instance: %d %s %v; the engine served %v\n%s", status, data, err, served.list(), h.Stderr())
	}
}
