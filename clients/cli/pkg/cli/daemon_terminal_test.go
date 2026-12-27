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
	_, _, rejectErr := client.attachTerminal(context.Background(), "op_1", time.Minute, strings.NewReader("echo hi\n"), &out1, &errOut1, false)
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
	_, _, attachErr := client2.attachTerminal(context.Background(), "op_1", time.Minute, strings.NewReader("echo should-run\n"), &out, &errOut, false)
	if attachErr == nil || !strings.Contains(attachErr.Error(), "SW_EXEC_STDIN_NOT_DELIVERED") {
		t.Fatalf("expected SW_EXEC_STDIN_NOT_DELIVERED when operation settled before stdin was sent, got %v", attachErr)
	}

	// Empty stdin on an already-settled operation is still allowed.
	_, _, emptyErr := client2.attachTerminal(context.Background(), "op_1", time.Minute, strings.NewReader(""), &out, &errOut, false)
	if emptyErr != nil {
		t.Fatalf("expected empty stdin on settled op to succeed, got %v", emptyErr)
	}
}

// swd holds a piece of input until it has room for it, for longer than it may take to start
// answering any other request.
func TestAttachTerminalWaitsWhileTheDaemonHoldsInput(t *testing.T) {
	shortenDaemonTimeoutsForTest(t, 100*time.Millisecond)
	dir, err := os.MkdirTemp("/tmp", "fth-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := dir + "/d.sock"
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	ended := make(chan struct{})
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			var input contract.TerminalInput
			_ = json.NewDecoder(r.Body).Decode(&input)
			if input.Kind == contract.TerminalInputKindStdin {
				// A client that gives up ends the request first.
				select {
				case <-r.Context().Done():
					return
				case <-time.After(3 * daemonResponseHeaderTimeout):
				}
			}
			w.WriteHeader(http.StatusNoContent)
			if input.Kind == contract.TerminalInputKindEOF {
				close(ended)
			}
			return
		}
		w.Header().Set("Content-Type", "application/x-ndjson")
		_ = http.NewResponseController(w).Flush()
		select {
		case <-ended:
			_, _ = w.Write([]byte("{\"kind\":\"exit\",\"status\":0}\n"))
		case <-r.Context().Done():
		}
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	status, _, err := newDaemonClient(socket).attachTerminal(ctx, "op_1", time.Minute, strings.NewReader("input\n"), io.Discard, io.Discard, false)
	if err != nil || status != 0 {
		t.Fatalf("a held piece of input failed the command: status %d, %v", status, err)
	}
}

func TestRunDaemonExecCancelsOperationOnAttachTimeout(t *testing.T) {
	origGrace := terminalAttachGrace
	terminalAttachGrace = 0
	t.Cleanup(func() { terminalAttachGrace = origGrace })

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
		// The command's own timeout bounds the attach wait.
		TimeoutSeconds: 1,
	})
	if runErr == nil || !strings.Contains(runErr.Error(), "SW_TERMINAL_NOT_FOUND") {
		t.Fatalf("expected SW_TERMINAL_NOT_FOUND attach timeout, got %v", runErr)
	}
	if !cancelSent.Load() {
		t.Fatalf("expected runDaemonExec to send %s when terminal attach timed out so the operation is not orphaned", kernel.CapabilityCancel)
	}
}

func TestAttachTerminalSurfacesRealFailureAndApprovalInsteadOfNotFound(t *testing.T) {
	t.Run("already-failed op with non-empty stdin surfaces real op failure", func(t *testing.T) {
		dir, err := os.MkdirTemp("/tmp", "ftf-*")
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

		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/terminal/"):
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"error":{"code":"failed","reason":"SW_TERMINAL_NOT_FOUND","message":"no active terminal session"}}`))
			case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/operations/"):
				_, _ = w.Write([]byte(`{"id":"op_fail1","state":"failed","result":{"error":{"code":"failed","reason":"SW_PROVIDER_UNAVAILABLE","message":"boat sandbox unreachable"}}}`))
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		})}
		go func() { _ = srv.Serve(ln) }()
		t.Cleanup(func() { _ = srv.Close() })

		client := newDaemonClient(socket)
		var out, errOut bytes.Buffer
		_, _, attachErr := client.attachTerminal(context.Background(), "op_fail1", time.Minute, strings.NewReader("payload"), &out, &errOut, false)
		if attachErr == nil || !strings.Contains(attachErr.Error(), "SW_PROVIDER_UNAVAILABLE") {
			t.Fatalf("expected real SW_PROVIDER_UNAVAILABLE instead of SW_TERMINAL_NOT_FOUND or SW_EXEC_STDIN_NOT_DELIVERED, got %v", attachErr)
		}
	})

	t.Run("approval-paused op fails fast with SW_APPROVAL_REQUIRED without cancelling", func(t *testing.T) {
		dir, err := os.MkdirTemp("/tmp", "ftw-*")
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
				"machine": map[string]any{"type": "string"},
				"argv":    map[string]any{"type": "array"},
				"stream":  map[string]any{"type": "boolean"},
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
					"contract_version": 8, "view": "registry", "cursor": "dmn_1:1:1",
					"coverage":  []any{},
					"rows":      []map[string]any{{"capability": capability.MachineExecV1, "schema_in": string(schemaDigest), "schema_out": string(schemaDigest)}},
					"omissions": map[string]any{"rows": 0},
				})
			case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/schemas/"):
				_ = json.NewEncoder(w).Encode(map[string]any{
					"contract_version": 8, "digest": string(schemaDigest),
					"dialect": "https://json-schema.org/draft/2020-12/schema", "schema": schemaObj,
				})
			case r.Method == http.MethodPost && r.URL.Path == "/v1/intents":
				_, _ = w.Write([]byte(`{"id":"op_wait1","capability":"machine.exec.v1","state":"running","authority":{"daemon":"dmn_1"}}`))
			case r.Method == http.MethodGet && r.URL.Path == "/v1/terminal/op_wait1":
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"error":{"code":"failed","reason":"SW_TERMINAL_NOT_FOUND","message":"no active terminal session"}}`))
			case r.Method == http.MethodGet && r.URL.Path == "/v1/operations/op_wait1":
				_, _ = w.Write([]byte(`{"id":"op_wait1","capability":"machine.exec.v1","state":"waiting"}`))
			case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/views/decisions"):
				_, _ = w.Write([]byte(`{"rows":[{"current":{"operation":"op_wait1","tree_root":"op_wait1","action":"machine.exec.v1","answer_key":"att_42","summary":"Allow machine.exec.v1?"}}]}`))
			case r.Method == http.MethodPost && r.URL.Path == "/v1/operations/op_wait1/intents":
				cancelSent.Store(true)
				_, _ = w.Write([]byte(`{"operation":{"id":"op_wait1","state":"cancelled"}}`))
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
		if runErr == nil || !strings.Contains(runErr.Error(), "SW_APPROVAL_REQUIRED") {
			t.Fatalf("expected SW_APPROVAL_REQUIRED for approval-paused op, got %v", runErr)
		}
		if cancelSent.Load() {
			t.Fatalf("must not cancel an operation that is waiting on approval")
		}
	})

	t.Run("POST /v1/terminal SW_TERMINAL_NOT_FOUND checks settled op outcome", func(t *testing.T) {
		dir, err := os.MkdirTemp("/tmp", "ftp-*")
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

		postHit := make(chan struct{}, 1)
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/v1/terminal/"):
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"error":{"code":"failed","reason":"SW_TERMINAL_NOT_FOUND","message":"terminal session ended"}}`))
				select {
				case postHit <- struct{}{}:
				default:
				}
			case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/terminal/"):
				w.Header().Set("Content-Type", "application/x-ndjson")
				if flusher, ok := w.(http.Flusher); ok {
					flusher.Flush()
				}
				select {
				case <-postHit:
				case <-r.Context().Done():
					return
				}
			case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/operations/"):
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"id":"op_post1","state":"failed","result":{"error":{"code":"failed","reason":"SW_EXEC_TIMEOUT","message":"guest exec timed out"}}}`))
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		})}
		go func() { _ = srv.Serve(ln) }()
		t.Cleanup(func() { _ = srv.Close() })

		client := newDaemonClient(socket)
		var out, errOut bytes.Buffer
		_, _, attachErr := client.attachTerminal(context.Background(), "op_post1", time.Minute, strings.NewReader("payload"), &out, &errOut, false)
		if attachErr == nil || !strings.Contains(attachErr.Error(), "SW_EXEC_TIMEOUT") {
			t.Fatalf("expected settled SW_EXEC_TIMEOUT on POST SW_TERMINAL_NOT_FOUND, got %v", attachErr)
		}
	})
}

func TestRunDaemonExecHydratesPartialOutputOnFailedOperation(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "fth-*")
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

	schemaObj := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"machine":         map[string]any{"type": "string"},
			"argv":            map[string]any{"type": "array"},
			"timeout_seconds": map[string]any{"type": "integer"},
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
				"contract_version": 8, "view": "registry", "cursor": "dmn_1:1:1",
				"coverage":  []any{},
				"rows":      []map[string]any{{"capability": capability.MachineExecV1, "schema_in": string(schemaDigest), "schema_out": string(schemaDigest)}},
				"omissions": map[string]any{"rows": 0},
			})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/schemas/"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"contract_version": 8, "digest": string(schemaDigest),
				"dialect": "https://json-schema.org/draft/2020-12/schema", "schema": schemaObj,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/intents":
			_, _ = w.Write([]byte(`{"id":"op_to1","capability":"machine.exec.v1","state":"failed","authority":{"daemon":"dmn_1"},"result":{"machine":"boat/ml-lab","status":124,"stdout":"progress 50%\n","stderr":"timeout signal\n","error":{"code":"failed","reason":"SW_EXEC_TIMEOUT","message":"command timed out after 5s"}}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	var outBuf, errBuf bytes.Buffer
	access := newDaemonAccess(socket, dir+"/intents", io.Discard)
	res, runErr := runDaemonExec(context.Background(), access, daemonExecRequest{
		Machine:        "boat/ml-lab",
		Argv:           []string{"python3", "eval.py"},
		TimeoutSeconds: 5,
		StdoutWriter:   &outBuf,
		StderrWriter:   &errBuf,
	})
	if runErr == nil || !strings.Contains(runErr.Error(), "SW_EXEC_TIMEOUT") {
		t.Fatalf("expected SW_EXEC_TIMEOUT, got %v", runErr)
	}
	if res.Stdout != "progress 50%\n" || outBuf.String() != "progress 50%\n" {
		t.Fatalf("expected partial stdout preserved, res=%q writer=%q", res.Stdout, outBuf.String())
	}
	if res.Stderr != "timeout signal\n" || errBuf.String() != "timeout signal\n" {
		t.Fatalf("expected partial stderr preserved, res=%q writer=%q", res.Stderr, errBuf.String())
	}
}

func TestNonInteractiveEnvHonoredOnMachineDestroy(t *testing.T) {
	t.Setenv("SOMEWHERE_NON_INTERACTIVE", "1")
	f := startExecFakeDaemon(t)
	f.execHandler = func(_ map[string]any) (int, string, string, *contract.ErrorDetail) {
		return 0, `{"repositories":[{"path":"services/api","present":true,"changed":0}]}`, "", nil
	}
	_, _, err := f.run("int-9054\n", "machine", "destroy", "int-9054")
	if err == nil || !strings.Contains(err.Error(), "SW_MACHINE_CONFIRMATION_REQUIRED") || f.deleteCalls != 0 {
		t.Fatalf("expected SW_MACHINE_CONFIRMATION_REQUIRED under SOMEWHERE_NON_INTERACTIVE=1, got err=%v calls=%d", err, f.deleteCalls)
	}
}

// TestStreamTerminalKeepsWaitingWhileTheOperationRuns covers a busy daemon: the session
// appears long after the client first asks, and one status read in between fails. Neither
// may end the wait while the Operation is in flight.
func TestStreamTerminalKeepsWaitingWhileTheOperationRuns(t *testing.T) {
	if got := terminalAttachTimeout(600, false); got < 600*time.Second {
		t.Fatalf("attach wait %s is shorter than the command's 600 s timeout", got)
	}
	if got := terminalAttachTimeout(0, false); got < defaultBatchExecTimeout {
		t.Fatalf("attach wait %s is shorter than swd's default timeout", got)
	}
	origFallback := terminalAttachFallbackTimeout
	terminalAttachFallbackTimeout = 600 * time.Millisecond
	t.Cleanup(func() { terminalAttachFallbackTimeout = origFallback })

	dir, err := os.MkdirTemp("/tmp", "ftk-*")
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

	started := time.Now()
	const appearsAfter = 1200 * time.Millisecond
	var failedOneRead atomic.Bool
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasPrefix(r.URL.Path, "/v1/operations/") {
			// Past the fallback wait, one failed read must not end the wait at once.
			if time.Since(started) > 700*time.Millisecond && failedOneRead.CompareAndSwap(false, true) {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			_, _ = w.Write([]byte(`{"id":"op_slow","state":"running"}`))
			return
		}
		if r.Method == http.MethodPost {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if time.Since(started) < appearsAfter {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"code":"failed","reason":"SW_TERMINAL_NOT_FOUND","message":"no active terminal session"}}`))
			return
		}
		_, _ = w.Write([]byte(`{"kind":"exit","status":0}` + "\n"))
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	var out, errOut bytes.Buffer
	status, attached, err := newDaemonClient(socket).attachTerminal(context.Background(), "op_slow", time.Minute, strings.NewReader(""), &out, &errOut, false)
	if err != nil || !attached || status != 0 {
		t.Fatalf("status=%d attached=%v err=%v", status, attached, err)
	}
	if !failedOneRead.Load() {
		t.Fatal("the fake never failed a status read, so the test proved nothing")
	}
}

func TestHydrateExecResultFailsClosedOnReclaimedOrMissingOutput(t *testing.T) {
	t.Run("reclaimed output_artifact returns error instead of exit 0", func(t *testing.T) {
		f := startWorkspaceIntentFakeDaemon(t)
		access := newDaemonAccess(f.socket, f.intents, io.Discard)
		resMap := map[string]any{"output_artifact": "ev_reclaimed"}
		op := contract.Operation{
			ID:     "op_reclaimed",
			State:  contract.OperationStateSucceeded,
			Result: &resMap,
		}
		var out daemonExecResult
		err := hydrateExecResult(t.Context(), access.client, op, &out, false, false)
		if err == nil || !strings.Contains(err.Error(), "ev_reclaimed") || !strings.Contains(err.Error(), "reclaimed") {
			t.Fatalf("expected reclaimed output_artifact error, got status=%d err=%v", out.Status, err)
		}
	})

	t.Run("missing status in nil result empty map and unreadable artifacts fallback returns error", func(t *testing.T) {
		f := startWorkspaceIntentFakeDaemon(t)
		access := newDaemonAccess(f.socket, f.intents, io.Discard)
		empty := map[string]any{}
		unreadableArt := map[string]any{
			"artifacts": []any{map[string]any{"reference": "ev_missing_art"}},
		}
		for _, tc := range []struct {
			name string
			op   contract.Operation
		}{
			{
				name: "nil result",
				op:   contract.Operation{ID: "op_nil", State: contract.OperationStateSucceeded, Result: nil},
			},
			{
				name: "empty result",
				op:   contract.Operation{ID: "op_empty", State: contract.OperationStateSucceeded, Result: &empty},
			},
			{
				name: "unreadable artifacts fallback",
				op:   contract.Operation{ID: "op_art", State: contract.OperationStateSucceeded, Result: &unreadableArt},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var out daemonExecResult
				err := hydrateExecResult(t.Context(), access.client, tc.op, &out, false, false)
				if err == nil || !strings.Contains(err.Error(), "no recoverable exit status") {
					t.Fatalf("%s: expected missing exit status error, got status=%d err=%v", tc.name, out.Status, err)
				}
			})
		}
	})

	t.Run("readable output_artifact hydrates status stdout and stderr", func(t *testing.T) {
		f := startWorkspaceIntentFakeDaemon(t)
		f.evidence.retain(t, "ev_exec7", map[string]any{
			"machine": "boat/ml-lab",
			"status":  float64(7),
			"stdout":  "out",
			"stderr":  "err",
		})
		access := newDaemonAccess(f.socket, f.intents, io.Discard)
		resMap := map[string]any{"output_artifact": "ev_exec7"}
		op := contract.Operation{
			ID:     "op_exec7",
			State:  contract.OperationStateSucceeded,
			Result: &resMap,
		}
		var out daemonExecResult
		if err := hydrateExecResult(t.Context(), access.client, op, &out, false, false); err != nil {
			t.Fatalf("unexpected hydrate error: %v", err)
		}
		if out.Status != 7 || out.Stdout != "out" || out.Stderr != "err" || out.Machine != "boat/ml-lab" {
			t.Fatalf("unexpected hydrated result: %+v", out)
		}
	})

	t.Run("runDaemonExec replay with reclaimed output_artifact fails instead of exit 0", func(t *testing.T) {
		dir, err := os.MkdirTemp("/tmp", "ftr-*")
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

		schemaObj := map[string]any{
			"type": "object",
			"properties": map[string]any{
				"machine": map[string]any{"type": "string"},
				"argv":    map[string]any{"type": "array"},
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
					"contract_version": 8, "view": "registry", "cursor": "dmn_1:1:1",
					"coverage":  []any{},
					"rows":      []map[string]any{{"capability": capability.MachineExecV1, "schema_in": string(schemaDigest), "schema_out": string(schemaDigest)}},
					"omissions": map[string]any{"rows": 0},
				})
			case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/schemas/"):
				_ = json.NewEncoder(w).Encode(map[string]any{
					"contract_version": 8, "digest": string(schemaDigest),
					"dialect": "https://json-schema.org/draft/2020-12/schema", "schema": schemaObj,
				})
			case r.Method == http.MethodGet && r.URL.Path == "/v1/intents/replay-key-1":
				_, _ = w.Write([]byte(`{"id":"op_replay_gone","capability":"machine.exec.v1","state":"succeeded","authority":{"daemon":"dmn_1"},"arguments":{"machine":"boat/ml-lab","argv":["false"]},"result":{"output_artifact":"ev_gone"}}`))
			case r.Method == http.MethodPost && r.URL.Path == "/v1/intents":
				_, _ = w.Write([]byte(`{"id":"op_replay_gone","capability":"machine.exec.v1","state":"succeeded","authority":{"daemon":"dmn_1"},"result":{"output_artifact":"ev_gone"}}`))
			case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/views/evidence"):
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"error":{"code":"not_found","reason":"SW_EVIDENCE_NOT_FOUND","message":"evidence ev_gone not found"}}`))
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		})}
		go func() { _ = srv.Serve(ln) }()
		t.Cleanup(func() { _ = srv.Close() })

		access := newDaemonAccess(socket, dir+"/intents", io.Discard)
		_, runErr := runDaemonExec(t.Context(), access, daemonExecRequest{
			Machine: "boat/ml-lab",
			Argv:    []string{"false"},
			Key:     "replay-key-1",
		})
		if runErr == nil || !strings.Contains(runErr.Error(), "SW_EXEC_OUTPUT_TRUNCATED") || !strings.Contains(runErr.Error(), "ev_gone") {
			t.Fatalf("expected SW_EXEC_OUTPUT_TRUNCATED for reclaimed replay output, got %v", runErr)
		}
	})

	t.Run("runDaemonExec stream exit without status falls back to hydration and fails when unavailable", func(t *testing.T) {
		dir, err := os.MkdirTemp("/tmp", "fts-*")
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

		schemaObj := map[string]any{
			"type": "object",
			"properties": map[string]any{
				"machine": map[string]any{"type": "string"},
				"argv":    map[string]any{"type": "array"},
				"stream":  map[string]any{"type": "boolean"},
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
					"contract_version": 8, "view": "registry", "cursor": "dmn_1:1:1",
					"coverage":  []any{},
					"rows":      []map[string]any{{"capability": capability.MachineExecV1, "schema_in": string(schemaDigest), "schema_out": string(schemaDigest)}},
					"omissions": map[string]any{"rows": 0},
				})
			case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/schemas/"):
				_ = json.NewEncoder(w).Encode(map[string]any{
					"contract_version": 8, "digest": string(schemaDigest),
					"dialect": "https://json-schema.org/draft/2020-12/schema", "schema": schemaObj,
				})
			case r.Method == http.MethodPost && r.URL.Path == "/v1/intents":
				_, _ = w.Write([]byte(`{"id":"op_no_status_frame","capability":"machine.exec.v1","state":"running","authority":{"daemon":"dmn_1"}}`))
			case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/v1/terminal/"):
				w.WriteHeader(http.StatusNoContent)
			case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/terminal/"):
				w.Header().Set("Content-Type", "application/x-ndjson")
				_, _ = w.Write([]byte("{\"kind\":\"exit\"}\n"))
			case r.Method == http.MethodGet && r.URL.Path == "/v1/operations/op_no_status_frame":
				_, _ = w.Write([]byte(`{"id":"op_no_status_frame","capability":"machine.exec.v1","state":"succeeded","result":{}}`))
			case r.Method == http.MethodGet && r.URL.Path == "/v1/operations/op_no_status_frame/events":
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = w.Write([]byte("id: dmn_1:1:2\nevent: settled\ndata: {}\n\n"))
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		})}
		go func() { _ = srv.Serve(ln) }()
		t.Cleanup(func() { _ = srv.Close() })

		access := newDaemonAccess(socket, dir+"/intents", io.Discard)
		_, runErr := runDaemonExec(t.Context(), access, daemonExecRequest{
			Machine: "boat/ml-lab",
			Argv:    []string{"false"},
			Stream:  true,
		})
		if runErr == nil || !strings.Contains(runErr.Error(), "no recoverable exit status") {
			t.Fatalf("expected missing exit status error when stream exit lacked status, got %v", runErr)
		}
	})

	t.Run("failed command without status preserves partial stdout and stderr", func(t *testing.T) {
		f := startWorkspaceIntentFakeDaemon(t)
		access := newDaemonAccess(f.socket, f.intents, io.Discard)
		resMap := map[string]any{
			"stdout": "partial out\n",
			"stderr": "partial err\n",
		}
		op := contract.Operation{
			ID:     "op_timeout_partial",
			State:  contract.OperationStateFailed,
			Result: &resMap,
		}
		var out daemonExecResult
		err := hydrateExecResult(t.Context(), access.client, op, &out, false, false)
		if err == nil || !strings.Contains(err.Error(), "no recoverable exit status") {
			t.Fatalf("expected missing exit status error, got %v", err)
		}
		if out.Stdout != "partial out\n" || out.Stderr != "partial err\n" {
			t.Fatalf("expected partial streams preserved before status error, got stdout=%q stderr=%q", out.Stdout, out.Stderr)
		}

		// End-to-end runDaemonExec on a timed-out operation without status must still write partial streams.
		dir, err := os.MkdirTemp("/tmp", "ftp-*")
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

		schemaObj := map[string]any{
			"type": "object",
			"properties": map[string]any{
				"machine": map[string]any{"type": "string"},
				"argv":    map[string]any{"type": "array"},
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
					"contract_version": 8, "view": "registry", "cursor": "dmn_1:1:1",
					"coverage":  []any{},
					"rows":      []map[string]any{{"capability": capability.MachineExecV1, "schema_in": string(schemaDigest), "schema_out": string(schemaDigest)}},
					"omissions": map[string]any{"rows": 0},
				})
			case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/schemas/"):
				_ = json.NewEncoder(w).Encode(map[string]any{
					"contract_version": 8, "digest": string(schemaDigest),
					"dialect": "https://json-schema.org/draft/2020-12/schema", "schema": schemaObj,
				})
			case r.Method == http.MethodPost && r.URL.Path == "/v1/intents":
				_, _ = w.Write([]byte(`{"id":"op_timed_out","capability":"machine.exec.v1","state":"failed","authority":{"daemon":"dmn_1"},"result":{"stdout":"partial out\n","stderr":"partial err\n","error":{"code":"failed","reason":"SW_EXEC_TIMEOUT","message":"timed out"}}}`))
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		})}
		go func() { _ = srv.Serve(ln) }()
		t.Cleanup(func() { _ = srv.Close() })

		var stdoutBuf, stderrBuf bytes.Buffer
		execAccess := newDaemonAccess(socket, dir+"/intents", io.Discard)
		execRes, execErr := runDaemonExec(t.Context(), execAccess, daemonExecRequest{
			Machine:      "boat/ml-lab",
			Argv:         []string{"sleep", "60"},
			StdoutWriter: &stdoutBuf,
			StderrWriter: &stderrBuf,
		})
		if execErr == nil || !strings.Contains(execErr.Error(), "SW_EXEC_TIMEOUT") {
			t.Fatalf("expected SW_EXEC_TIMEOUT failure, got %v", execErr)
		}
		if execRes.Stdout != "partial out\n" || execRes.Stderr != "partial err\n" || stdoutBuf.String() != "partial out\n" || stderrBuf.String() != "partial err\n" {
			t.Fatalf("expected partial stdout/stderr preserved on failed exec, got res=(%q,%q) writers=(%q,%q)", execRes.Stdout, execRes.Stderr, stdoutBuf.String(), stderrBuf.String())
		}
	})
}

func TestRunWorkloadReclaimedOutputArtifactFailsClosed(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "frr-*")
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

	schemaObj := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"command":         map[string]any{"type": "array"},
			"keep":            map[string]any{"type": "boolean"},
			"mode":            map[string]any{"type": "string"},
			"workload":        map[string]any{"type": "string"},
			"machine":         map[string]any{"type": "string"},
			"checkout_dir":    map[string]any{"type": "string"},
			"cwd":             map[string]any{"type": "string"},
			"artifacts":       map[string]any{"type": "array"},
			"env":             map[string]any{"type": "object"},
			"timeout_seconds": map[string]any{"type": "integer"},
			"instance":        map[string]any{"type": "string"},
			"shards":          map[string]any{"type": "integer"},
			"memory_mib":      map[string]any{"type": "integer"},
			"allow_payg":      map[string]any{"type": "boolean"},
			"budget_per_hour": map[string]any{"type": "number"},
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
				"contract_version": 8, "view": "registry", "cursor": "dmn_1:1:1",
				"coverage":  []any{},
				"rows":      []map[string]any{{"capability": capability.OffloadRunV1, "schema_in": string(schemaDigest), "schema_out": string(schemaDigest)}},
				"omissions": map[string]any{"rows": 0},
			})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/schemas/"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"contract_version": 8, "digest": string(schemaDigest),
				"dialect": "https://json-schema.org/draft/2020-12/schema", "schema": schemaObj,
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/intents/replay-1":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"code":"not_found","reason":"SW_OPERATION_NOT_FOUND","message":"not found"}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/intents":
			_, _ = w.Write([]byte(`{"id":"op_run_reclaimed","capability":"offload.run.v1","state":"succeeded","authority":{"daemon":"dmn_1"},"result":{"output_artifact":"ev_reclaimed_run"}}`))
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/views/evidence"):
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"code":"not_found","reason":"SW_EVIDENCE_NOT_FOUND","message":"evidence ev_reclaimed_run not found"}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	var stdout, stderr bytes.Buffer
	cmd := NewRootCommand(Dependencies{
		DaemonSocket: socket,
		IntentDir:    dir + "/intents",
		Out:          &stdout,
		ErrOut:       &stderr,
	})
	cmd.SetArgs([]string{"run", "--where", "remote", "--key", "replay-1", "--", "false"})
	runErr := cmd.Execute()
	if runErr == nil || !strings.Contains(runErr.Error(), "SW_RUN_OUTPUT_UNAVAILABLE") {
		t.Fatalf("expected SW_RUN_OUTPUT_UNAVAILABLE for reclaimed run output, got stdout=%q stderr=%q err=%v", stdout.String(), stderr.String(), runErr)
	}
	if strings.Contains(stdout.String(), "Completed") {
		t.Fatalf("sw run must not report completion on reclaimed output: stdout=%q", stdout.String())
	}
}
