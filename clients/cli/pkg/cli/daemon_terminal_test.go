package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
)

func TestMachineForwardCommand(t *testing.T) {
	f := startExecFakeDaemon(t)
	stdout, _, err := f.run("", "machine", "forward", "9054", "8080", "--listen-port", "18080", "--duration", "5", "-o", "json")
	if err != nil {
		t.Fatalf("machine forward failed: %v", err)
	}
	if len(f.sent) != 1 || f.sent[0].Capability != capability.MachineForwardV1 {
		t.Fatalf("sent=%+v", f.sent)
	}
	args := f.sent[0].Arguments
	if args["machine"] != "firecracker/int-9054" || args["guest_port"] != float64(8080) || args["listen_port"] != float64(18080) || args["duration_seconds"] != float64(5) {
		t.Fatalf("args=%+v", args)
	}
	if !strings.Contains(stdout, `"succeeded"`) {
		t.Fatalf("stdout=%q", stdout)
	}
	if _, _, err := f.run("", "machine", "forward", "9054", "0"); err == nil || !strings.Contains(err.Error(), "SW_FORWARD_PORT_INVALID") {
		t.Fatalf("expected invalid port error, got %v", err)
	}
}

func TestAppleSSHProxyViaDaemon(t *testing.T) {
	// Verify proxyTCP + appleSSHProxy start + View address resolution end-to-end.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = io.Copy(conn, conn)
	}()

	var out bytes.Buffer
	if err := proxyTCP(context.Background(), listener.Addr().String(), "int-9313", strings.NewReader("ssh-banner\n"), &out); err != nil {
		t.Fatalf("proxyTCP: %v", err)
	}
	if out.String() != "ssh-banner\n" {
		t.Fatalf("echoed=%q", out.String())
	}

	// Verify appleSSHProxy submits machine.start.v1 and rejects missing IP cleanly.
	f := startExecFakeDaemon(t)
	f.startAddr = ""
	access := newDaemonAccess(f.socket, f.intents, io.Discard)
	err = appleSSHProxy(context.Background(), access, "int-9313", strings.NewReader(""), &out)
	if err == nil || !strings.Contains(err.Error(), "SW_APPLE_SSH_UNAVAILABLE") {
		t.Fatalf("expected missing IP error, got %v", err)
	}
	if len(f.sent) != 1 || f.sent[0].Capability != capability.MachineStartV1 || f.sent[0].Arguments["machine"] != "apple/int-9313" {
		t.Fatalf("sent=%+v", f.sent)
	}
}

func TestMachineComponentServiceDetailAndWorkspaceViaDaemon(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	f := startExecFakeDaemon(t)
	var cmds [][]string
	f.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
		rawArgv, _ := args["argv"].([]any)
		argv := make([]string, len(rawArgv))
		for i, a := range rawArgv {
			argv[i], _ = a.(string)
		}
		cmds = append(cmds, argv)
		switch {
		case len(argv) >= 3 && argv[0] == "sh" && argv[1] == "-c" && strings.Contains(argv[2], `"repositories"`):
			return 0, `{"repositories":[{"path":"services/api","present":true,"branch":"INT-9054","changed":1},{"path":"frontends/frontend","present":true,"branch":"master","changed":0},{"path":"tools/other","present":true,"branch":"master","changed":0}]}`, "", nil
		case len(argv) >= 2 && argv[0] == "systemctl" && argv[1] == "show":
			return 0, "active\n", "", nil
		case len(argv) >= 2 && argv[0] == "sudo" && argv[1] == "journalctl":
			return 0, "api log line\n", "", nil
		default:
			return 0, "", "", nil
		}
	}

	if _, _, err := f.run("", "machine", "component", "9054", "restart", "api"); err != nil {
		t.Fatalf("machine component: %v", err)
	}
	stdout, _, err := f.run("", "machine", "service", "9054", "status", "api")
	if err != nil || !strings.Contains(stdout, "active") {
		t.Fatalf("machine service status: stdout=%q err=%v", stdout, err)
	}
	stdout, _, err = f.run("", "machine", "service", "9054", "logs", "api", "--lines", "10")
	if err != nil || !strings.Contains(stdout, "api log line") {
		t.Fatalf("machine service logs: stdout=%q err=%v", stdout, err)
	}
	stdout, _, err = f.run("", "machine", "detail", "9054")
	if err != nil || !strings.Contains(stdout, `"int-9054"`) || !strings.Contains(stdout, `"INT-9054"`) {
		t.Fatalf("machine detail: stdout=%q err=%v", stdout, err)
	}
	stdout, _, err = f.run("", "machine", "workspace", "9054")
	if err != nil {
		t.Fatalf("machine workspace: %v", err)
	}
	wsPath := strings.TrimSpace(stdout)
	data, err := os.ReadFile(wsPath)
	if err != nil {
		t.Fatalf("read workspace %q: %v", wsPath, err)
	}
	var ws struct {
		Folders []struct {
			Name string `json:"name"`
			URI  string `json:"uri"`
		} `json:"folders"`
	}
	if err := json.Unmarshal(data, &ws); err != nil || len(ws.Folders) != 2 {
		t.Fatalf("workspace=%s err=%v", data, err)
	}
	if len(cmds) < 5 {
		t.Fatalf("expected daemon exec calls, got %v", cmds)
	}
}

func TestAttachTerminalRefusesSilentStdinDrop(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "ftd-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := dir + "/d.sock"
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	// Fake daemon whose GET /v1/terminal/{op} emits exit 0 after POST /v1/terminal/{op} rejects stdin.
	rejected := make(chan struct{}, 1)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/v1/terminal/"):
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":{"code":"failed","reason":"SW_TERMINAL_WRITE_FAILED","message":"op_1 has no interactive input control"}}`))
			select {
			case rejected <- struct{}{}:
			default:
			}
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/terminal/"):
			w.Header().Set("Content-Type", "application/x-ndjson")
			flusher, _ := w.(http.Flusher)
			if flusher != nil {
				flusher.Flush()
			}
			select {
			case <-rejected:
			case <-r.Context().Done():
				return
			}
			_, _ = w.Write([]byte("{\"kind\":\"exit\",\"status\":0}\n"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	client := newDaemonClient(socket)
	var out1, errOut1 bytes.Buffer
	_, _, rejectErr := client.attachTerminal(context.Background(), "op_1", strings.NewReader("echo hi\n"), &out1, &errOut1, false)
	if rejectErr == nil || !strings.Contains(rejectErr.Error(), "SW_EXEC_STDIN_NOT_DELIVERED") {
		t.Fatalf("expected SW_EXEC_STDIN_NOT_DELIVERED when POST /v1/terminal rejects stdin, got %v", rejectErr)
	}

	// Also test the already-settled case: GET returns SW_TERMINAL_NOT_FOUND and op is succeeded.
	dir2, err := os.MkdirTemp("/tmp", "ftd2-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir2) })
	socket2 := dir2 + "/d.sock"
	ln2, err := net.Listen("unix", socket2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln2.Close() })
	srv2 := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/terminal/"):
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"code":"failed","reason":"SW_TERMINAL_NOT_FOUND","message":"no active terminal session"}}`))
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/operations/"):
			_, _ = w.Write([]byte(`{"id":"op_1","state":"succeeded"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})}
	go func() { _ = srv2.Serve(ln2) }()
	t.Cleanup(func() { _ = srv2.Close() })

	client2 := newDaemonClient(socket2)
	var out, errOut bytes.Buffer
	_, _, attachErr := client2.attachTerminal(context.Background(), "op_1", strings.NewReader("echo should-run\n"), &out, &errOut, false)
	if attachErr == nil || !strings.Contains(attachErr.Error(), "SW_EXEC_STDIN_NOT_DELIVERED") {
		t.Fatalf("expected SW_EXEC_STDIN_NOT_DELIVERED when operation settled before stdin was sent, got %v", attachErr)
	}

	// Empty stdin on an already-settled operation is still allowed.
	_, _, emptyErr := client2.attachTerminal(context.Background(), "op_1", strings.NewReader(""), &out, &errOut, false)
	if emptyErr != nil {
		t.Fatalf("expected empty stdin on settled op to succeed, got %v", emptyErr)
	}
}

func TestRunDaemonExecCancelsOperationOnAttachTimeout(t *testing.T) {
	origAttach := terminalAttachTimeout
	origFallback := terminalAttachFallbackTimeout
	terminalAttachTimeout = 150 * time.Millisecond
	terminalAttachFallbackTimeout = 100 * time.Millisecond
	t.Cleanup(func() {
		terminalAttachTimeout = origAttach
		terminalAttachFallbackTimeout = origFallback
	})

	dir, err := os.MkdirTemp("/tmp", "ftc-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := dir + "/d.sock"
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var cancelSent atomic.Bool
	schemaObj := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"machine":         map[string]any{"type": "string"},
			"argv":            map[string]any{"type": "array"},
			"dir":             map[string]any{"type": "string"},
			"stdin":           map[string]any{"type": "string"},
			"timeout_seconds": map[string]any{"type": "integer"},
			"terminal":        map[string]any{"type": "object"},
			"stream":          map[string]any{"type": "boolean"},
			"instance":        map[string]any{"type": "string"},
		},
	}
	schemaDigest, err := kernel.DigestOf(schemaObj)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/daemon":
			_, _ = w.Write([]byte(`{"view":"daemon","cursor":"dmn_1:1:1","arguments":{"daemon":"dmn_1"},"rows":[]}`))
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/views/registry"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"contract_version": 8,
				"view":             "registry",
				"cursor":           "dmn_1:1:1",
				"coverage":         []any{},
				"rows": []map[string]any{
					{"capability": capability.MachineExecV1, "schema_in": string(schemaDigest), "schema_out": string(schemaDigest)},
					{"capability": kernel.CapabilityCancel, "schema_in": string(schemaDigest), "schema_out": string(schemaDigest)},
				},
				"omissions": map[string]any{"rows": 0},
			})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/schemas/"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"contract_version": 8,
				"digest":           string(schemaDigest),
				"dialect":          "https://json-schema.org/draft/2020-12/schema",
				"schema":           schemaObj,
			})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/views/machines"):
			_, _ = w.Write([]byte(`{"rows":[{"current":{"machine":"boat/ml-lab","provider_instance":"boat","observed":"running","fleet":{"name":"ml-lab","provider":"boat","state":"running"}}}]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/intents":
			_, _ = w.Write([]byte(`{"id":"op_attach_timeout","state":"running","authority":{"daemon":"dmn_1"}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/terminal/op_attach_timeout":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"code":"failed","reason":"SW_TERMINAL_NOT_FOUND","message":"no active terminal session"}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/operations/op_attach_timeout":
			_, _ = w.Write([]byte(`{"id":"op_attach_timeout","state":"running"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/operations/op_attach_timeout/intents":
			var body struct {
				Capability string `json:"capability"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body.Capability == kernel.CapabilityCancel {
				cancelSent.Store(true)
			}
			_, _ = w.Write([]byte(`{"operation":{"id":"op_attach_timeout","state":"running"}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	access := newDaemonAccess(socket, dir+"/intents", io.Discard)
	_, runErr := runDaemonExec(context.Background(), access, daemonExecRequest{
		Machine:     "boat/ml-lab",
		Argv:        []string{"sh", "-c", "cat"},
		Stream:      true,
		StdinReader: strings.NewReader("payload"),
	})
	if runErr == nil || !strings.Contains(runErr.Error(), "SW_TERMINAL_NOT_FOUND") {
		t.Fatalf("expected SW_TERMINAL_NOT_FOUND attach timeout, got %v", runErr)
	}
	if !cancelSent.Load() {
		t.Fatalf("expected runDaemonExec to send %s when terminal attach timed out so the operation is not orphaned", kernel.CapabilityCancel)
	}
}
