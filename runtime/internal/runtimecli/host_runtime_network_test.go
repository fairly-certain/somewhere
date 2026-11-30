package runtimecli

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestNetworkCLIKeepsReviewPassiveAndSendsExplicitSelections(t *testing.T) {
	t.Parallel()
	// A socket path must fit in sun_path (104 bytes), which a macOS t.TempDir overruns.
	dir, err := os.MkdirTemp("/tmp", "forge-net")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "api.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	type operation struct {
		Method, Path string
		Body         map[string]any
	}
	calls := make(chan operation, 10)
	id := strings.Repeat("a", 32)
	hash := strings.Repeat("b", 64)
	server := &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Sw-Runtime-Protocol", "1")
		if r.Header.Get("X-Sw-Runtime-Protocol") != "1" {
			t.Error("missing runtime protocol")
		}
		var body map[string]any
		if r.ContentLength != 0 {
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Error(err)
			}
		}
		calls <- operation{r.Method, r.URL.Path, body}
		switch r.URL.Path {
		case "/v1/status":
			_, _ = w.Write([]byte(`{"protocol":1,"capabilities":["network-topology","network-carrier","network-services","network-firewall","host-dns-routing"]}`))
		case "/v1/network/plan":
			_, _ = w.Write([]byte(`{"spec":{"subnet":"10.210.220.0/24","mtu":1280},"gateway":"10.210.220.1","bridge":"forgebr0"}`))
		case "/v1/network/initialise":
			_, _ = w.Write([]byte(`{"id":"` + id + `","spec":{"subnet":"10.210.220.0/24","mtu":1280},"stage":"topology-ready","bridge_index":17,"carrier_index":18}`))

		case "/v1/network/firewall/plan":
			_, _ = w.Write([]byte(`{"network_id":"` + id + `","policy_sha256":"` + hash + `"}`))
		case "/v1/network/firewall":
			_, _ = w.Write([]byte(`{"network_id":"` + id + `","desired_sha256":"` + hash + `","observed_sha256":"` + hash + `","stage":"ready"}`))
		case "/v1/network/services/plan":
			_, _ = w.Write([]byte(`{"network_id":"` + id + `","config_sha256":"` + hash + `"}`))
		case "/v1/network/services":
			_, _ = w.Write([]byte(`{"network_id":"` + id + `","config_sha256":"` + hash + `","stage":"ready","observation":{"pid":1234,"invocation_id":"` + id + `","config_sha256":"` + hash + `"}}`))
		case "/v1/network/resolver/plan":
			_, _ = w.Write([]byte(`{"network_id":"` + id + `","domain":"forge.test","dns_generation":"` + hash + `"}`))
		case "/v1/network/resolver":
			_, _ = w.Write([]byte(`{"plan":{"network_id":"` + id + `","domain":"forge.test","dns_generation":"` + hash + `"},"stage":"ready","observation":{"dns_generation":"` + hash + `"}}`))
		default:
			t.Errorf("unexpected operation %s", r.URL.Path)
			http.Error(w, "unexpected", http.StatusNotFound)
		}
	})}
	go func() { _ = server.Serve(listener) }()
	defer func() { _ = server.Close() }()
	for _, test := range []struct {
		subcommand   string
		apply        bool
		method, path string
	}{
		{"init", false, http.MethodPost, "/v1/network/plan"},
		{"init", true, http.MethodPost, "/v1/network/initialise"},
		{"services", false, http.MethodGet, "/v1/network/services/plan"},
		{"services", true, http.MethodPost, "/v1/network/services"},
		{"firewall", false, http.MethodGet, "/v1/network/firewall/plan"},
		{"firewall", true, http.MethodPost, "/v1/network/firewall"},
		{"resolver", false, http.MethodGet, "/v1/network/resolver/plan"},
		{"resolver", true, http.MethodPost, "/v1/network/resolver"},
	} {
		var stdout, stderr bytes.Buffer
		command := NewRootCommand(Dependencies{Out: &stdout, ErrOut: &stderr})
		args := []string{"host", "runtime", "network", test.subcommand, "--socket", socket, "--output", "json"}
		var wantBody map[string]any
		if test.subcommand == "init" {
			args = append(args, "--subnet", "10.210.220.0/24", "--mtu", "1280")
			wantBody = map[string]any{"subnet": "10.210.220.0/24", "mtu": float64(1280)}
		}
		if test.apply {
			args = append(args, "--apply")
		}
		command.SetArgs(args)
		if err := command.ExecuteContext(t.Context()); err != nil {
			t.Fatal(err, stderr.String())
		}
		var result map[string]any
		if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
			t.Fatal("invalid structured result", err)
		}
		if test.apply {
			if call := <-calls; call.Path != "/v1/status" {
				t.Fatal("apply omitted capability negotiation", call)
			}
		}
		call := <-calls
		if call.Method != test.method || call.Path != test.path || !reflect.DeepEqual(call.Body, wantBody) {
			t.Fatal("CLI changed selection or applied a review", call)
		}
		if len(calls) != 0 {
			t.Fatal("unexpected extra network operation")
		}
	}
}
