package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"math/rand"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"testing"
	"testing/quick"
	"time"
	"unicode/utf8"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
)

// fakeMCP answers POST /v1/mcp on a Unix socket: tools/call starts a task that tasks/get
// completes on its second read, a slow method answers only when its request ends, and
// every request's headers are recorded.
type fakeMCP struct {
	socket  string
	mu      sync.Mutex
	headers []http.Header
	bodies  []map[string]any
	gets    int
}

func newFakeMCP(t *testing.T) *fakeMCP {
	t.Helper()
	dir, err := os.MkdirTemp("", "mcp")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	f := &fakeMCP{socket: filepath.Join(dir, "sw-api.sock")}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/mcp", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var m map[string]any
		_ = json.Unmarshal(body, &m)
		f.mu.Lock()
		f.headers, f.bodies = append(f.headers, r.Header.Clone()), append(f.bodies, m)
		f.mu.Unlock()
		id := m["id"]
		if id == nil {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		var result map[string]any
		switch m["method"] {
		case "slow":
			<-r.Context().Done()
			return
		case "tools/list":
			result = map[string]any{
				"resultType": "complete",
				"tools": []any{
					map[string]any{"name": "workspace.read.v1", "description": "Read a file (<path>)."},
					map[string]any{"name": "view.read", "description": "Read a View."},
				},
			}
		case "tools/call":
			result = map[string]any{"resultType": "task", "taskId": "op_1", "status": "working", "statusMessage": "op_1 is accepted.", "pollIntervalMs": 1}
		case "tasks/get":
			f.mu.Lock()
			f.gets++
			gets := f.gets
			f.mu.Unlock()
			result = map[string]any{"resultType": "complete", "taskId": "op_1", "status": "working", "pollIntervalMs": 1}
			if gets > 1 {
				result = map[string]any{"resultType": "complete", "taskId": "op_1", "status": "completed", "result": map[string]any{
					"resultType": "complete", "isError": false, "structuredContent": map[string]any{"state": "running"},
					"content": []any{map[string]any{"type": "text", "text": "int-9313 is running."}},
				}}
			}
		case "resources/read":
			uri := m["params"].(map[string]any)["uri"]
			if uri == "sw://views/notes" {
				refused := map[string]any{"code": "failed", "reason": "SW_VIEW_UNKNOWN", "message": "no View is named notes",
					"hint": "An Operation's notes are in its operation View: read sw://views/operation?operation=<op_ID>."}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{
					"code": -32602, "message": "Resource not found: sw://views/notes. SW_VIEW_UNKNOWN: no View is named notes",
					"data": map[string]any{"error": refused}}})
				return
			}
			view, _ := json.Marshal(map[string]any{"view": "read", "arguments": map[string]any{"uri": uri}})
			result = map[string]any{"resultType": "complete", "contents": []any{map[string]any{"uri": uri, "mimeType": "application/json", "text": string(view)}}}
		default:
			result = map[string]any{"resultType": "complete", "method": m["method"]}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
	})
	listener, err := net.Listen("unix", f.socket)
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: mux, ReadHeaderTimeout: time.Second}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })
	return f
}

func rpcLine(id any, method string, params map[string]any) string {
	params["_meta"] = map[string]any{"io.modelcontextprotocol/protocolVersion": contract.MCPRevision}
	m := map[string]any{"jsonrpc": "2.0", "method": method, "params": params}
	if id != nil {
		m["id"] = id
	}
	text, _ := json.Marshal(m)
	return string(text) + "\n"
}

// forge mcp serve relays each line to the socket with the Streamable HTTP headers
// mirrored from it and the delegation, answers each request once on stdout, never a
// notification, and ends a request the client cancels.
func TestMCPServeRelaysStdioToTheSocket(t *testing.T) {
	f := newFakeMCP(t)
	input := rpcLine(1, "server/discover", map[string]any{}) +
		rpcLine(2, "tools/call", map[string]any{"name": "machine.start.v1", "arguments": map[string]any{}}) +
		rpcLine(3, "resources/read", map[string]any{"uri": "sw://views/machine?machine=apple/int-9313 é"}) +
		rpcLine(4, "slow", map[string]any{}) +
		rpcLine(nil, "notifications/initialized", map[string]any{}) +
		rpcLine(nil, "notifications/cancelled", map[string]any{"requestId": 4})
	var out bytes.Buffer
	if err := relayMCP(t.Context(), strings.NewReader(input), &out, newDaemonClient(f.socket), mcpRelay{delegation: "dec_01JBQA0Z9Y8X7W6V584T3S2R1Q"}); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("answers:\n%s", out.String())
	}
	for _, line := range lines {
		if strings.Contains(line, `"id":4`) {
			t.Errorf("the cancelled request was answered: %s", line)
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	names := map[string]string{}
	for i, h := range f.headers {
		method, _ := f.bodies[i]["method"].(string)
		if h.Get(contract.APIHeader) != "1" || h.Get(contract.MCPHeaderMethod) != method || h.Get(contract.MCPHeaderProtocolVersion) != contract.MCPRevision ||
			h.Get(contract.DelegationHeader) != "dec_01JBQA0Z9Y8X7W6V584T3S2R1Q" || h.Get(mcpProfileHeader) != "" {
			t.Errorf("%s was sent with %v", method, h)
		}
		names[method] = h.Get(contract.MCPHeaderName)
	}
	if names["tools/call"] != "machine.start.v1" || !strings.HasPrefix(names["resources/read"], "=?base64?") || names["server/discover"] != "" {
		t.Errorf("Mcp-Name: %v", names)
	}
	if _, ok := names["notifications/cancelled"]; ok {
		t.Error("the cancellation was forwarded")
	}
}

// forge mcp call follows the task tools/call returns until it completes and prints the
// tool result, with the key in _meta.
func TestMCPCallFollowsItsTask(t *testing.T) {
	f := newFakeMCP(t)
	var stdout, stderr bytes.Buffer
	command := NewRootCommand(Dependencies{
		Out: &stdout, ErrOut: &stderr, DaemonSocket: f.socket, IntentDir: t.TempDir(),
		LoadConfig: func(config.Options) (config.Config, error) { return config.Config{}, nil },
	})
	command.SetArgs([]string{"mcp", "call", "machine.start.v1", `{"machine": "apple/int-9313"}`, "--key", "wake-9313"})
	if err := command.Execute(); err != nil {
		t.Fatalf("%v\n%s", err, stderr.String())
	}
	if !strings.Contains(stdout.String(), `"state": "running"`) || !strings.Contains(stderr.String(), "op_1 is accepted.") {
		t.Fatalf("stdout:\n%s\nstderr:\n%s", stdout.String(), stderr.String())
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	meta := f.bodies[0]["params"].(map[string]any)["_meta"].(map[string]any)
	if meta[contract.MCPMetaKey] != "wake-9313" || f.gets != 2 || meta["io.modelcontextprotocol/clientCapabilities"].(map[string]any)["extensions"] == nil {
		t.Fatalf("sent %v after %d reads", f.bodies[0], f.gets)
	}
	command.SetArgs([]string{"mcp", "call", "machine.start.v1", "[1]"})
	if err := command.Execute(); errorCode(err) != "SW_MCP_ARGUMENTS" {
		t.Fatalf("arguments that are not an object: %v", err)
	}
}

// forge mcp read and forge mcp evidence are one resources/read each: a View's URI with its
// arguments as the query, and an evidence reference's with its selector, as the run the
// delegation names; the View is printed.
// A refusal prints as the daemon's reason, once, with its next action as the hint and each
// View it names followed by the forge mcp command that reads it.
func TestAnMCPRefusalPrintsItsReasonAndNextAction(t *testing.T) {
	f := newFakeMCP(t)
	command := NewRootCommand(Dependencies{DaemonSocket: f.socket, IntentDir: t.TempDir(), Out: io.Discard, ErrOut: io.Discard,
		LoadConfig: func(config.Options) (config.Config, error) { return config.Config{}, nil }})
	command.SetArgs([]string{"mcp", "read", "notes"})
	err := command.Execute()
	if errorCode(err) != "SW_VIEW_UNKNOWN" {
		t.Fatalf("code %q: %v", errorCode(err), err)
	}
	text := err.Error()
	for _, want := range []string{
		"SW_VIEW_UNKNOWN: resources/read sw://views/notes: no View is named notes",
		"Hint: An Operation's notes are in its operation View: read sw://views/operation?operation=<op_ID> (sw mcp read operation --arg operation=<op_ID>).",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("%q does not contain %q", text, want)
		}
	}
	if strings.Count(text, "SW_VIEW_UNKNOWN") != 1 {
		t.Errorf("the reason is printed more than once: %s", text)
	}

	failed := toolError(map[string]any{
		"isError": true,
		"content": []any{map[string]any{"type": "text", "text": "SW_INTENT_ARGUMENTS: a note's text is 2,433 bytes, over the limit of 2,048 bytes by 385. Shorten it."}},
		"_meta":   map[string]any{"dev.fairlycertain.somewhere/error": map[string]any{"reason": "SW_INTENT_ARGUMENTS", "hint": "Shorten it."}},
	})
	if failed.Code != "SW_INTENT_ARGUMENTS" || failed.Hint != "Shorten it." || strings.Contains(failed.Message, "Shorten") {
		t.Errorf("tool error %+v", failed)
	}
	if got := withCommands("Read sw://evidence/ev_1?selector=/records, then sw://views/facts?subject=apple/int-9313."); got != "Read sw://evidence/ev_1?selector=/records (sw mcp evidence ev_1 --selector /records), then sw://views/facts?subject=apple/int-9313 (sw mcp read facts --arg subject=apple/int-9313)." {
		t.Errorf("withCommands: %s", got)
	}
}

func TestMCPReadAndEvidenceAreResourceReads(t *testing.T) {
	f := newFakeMCP(t)
	for _, c := range []struct {
		args []string
		uri  string
	}{
		{[]string{"mcp", "read", "diagnosis", "--arg", "profile=learner", "--arg", "machine=apple/int-9313", "--delegation", "dec_1"}, "sw://views/diagnosis?machine=apple%2Fint-9313&profile=learner"},
		{[]string{"mcp", "evidence", "sw://evidence/ev_1", "--selector", "/records/0/log_tail"}, "sw://evidence/ev_1?selector=%2Frecords%2F0%2Flog_tail"},
	} {
		var stdout, stderr bytes.Buffer
		command := NewRootCommand(Dependencies{
			Out: &stdout, ErrOut: &stderr, DaemonSocket: f.socket, IntentDir: t.TempDir(),
			LoadConfig: func(config.Options) (config.Config, error) { return config.Config{}, nil },
		})
		command.SetArgs(c.args)
		if err := command.Execute(); err != nil {
			t.Fatalf("%v: %v\n%s", c.args, err, stderr.String())
		}
		if !strings.Contains(stdout.String(), c.uri) {
			t.Errorf("%v read %s", c.args, stdout.String())
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if got := f.headers[0].Get(contract.DelegationHeader); got != "dec_1" || f.headers[0].Get(contract.MCPHeaderMethod) != "resources/read" {
		t.Errorf("headers %v", f.headers[0])
	}
	command := NewRootCommand(Dependencies{DaemonSocket: f.socket, IntentDir: t.TempDir(), Out: io.Discard, ErrOut: io.Discard,
		LoadConfig: func(config.Options) (config.Config, error) { return config.Config{}, nil }})
	command.SetArgs([]string{"mcp", "read", "facts", "--arg", "machine"})
	if err := command.Execute(); errorCode(err) != "SW_MCP_ARGUMENTS" {
		t.Fatalf("an argument that is not name=value: %v", err)
	}
}

// forge mcp serve --profile coding names the profile on every request it relays, and an
// unknown profile is refused before anything is sent.
func TestMCPServeForwardsItsProfile(t *testing.T) {
	f := newFakeMCP(t)
	input := rpcLine(1, "server/discover", map[string]any{}) +
		rpcLine(2, "tools/list", map[string]any{}) +
		rpcLine(3, "tools/call", map[string]any{"name": "workspace.read.v1", "arguments": map[string]any{}})
	var stdout, stderr bytes.Buffer
	command := NewRootCommand(Dependencies{
		In: strings.NewReader(input), Out: &stdout, ErrOut: &stderr, DaemonSocket: f.socket, IntentDir: t.TempDir(),
	})
	command.SetArgs([]string{"mcp", "serve", "--profile", "coding"})
	if err := command.Execute(); err != nil {
		t.Fatalf("%v: %s", err, stderr.String())
	}
	if lines := strings.Split(strings.TrimSpace(stdout.String()), "\n"); len(lines) != 3 {
		t.Fatalf("answers:\n%s", stdout.String())
	}
	f.mu.Lock()
	if len(f.headers) != 3 {
		t.Fatalf("%d requests were sent", len(f.headers))
	}
	for i, h := range f.headers {
		if got := h.Get(mcpProfileHeader); got != "coding" {
			t.Errorf("%v was sent with %s %q", f.bodies[i]["method"], mcpProfileHeader, got)
		}
	}
	f.headers = nil
	f.mu.Unlock()

	stdout.Reset()
	command = NewRootCommand(Dependencies{
		In: strings.NewReader(input), Out: &stdout, ErrOut: &stderr, DaemonSocket: f.socket, IntentDir: t.TempDir(),
	})
	command.SetArgs([]string{"mcp", "serve", "--profile", "everything"})
	err := command.Execute()
	if err == nil || !strings.Contains(err.Error(), "everything") {
		t.Fatalf("an unknown profile was not refused: %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.headers) != 0 || stdout.Len() != 0 {
		t.Errorf("an unknown profile relayed %d requests: %s", len(f.headers), stdout.String())
	}
}

func TestMCPCommandsForwardContextHeader(t *testing.T) {
	f := newFakeMCP(t)

	for _, args := range [][]string{
		{"--context", "vsware", "mcp", "read", "decisions"},
		{"--context", "vsware", "mcp", "call", "machine.start.v1", `{"machine":"firecracker/int-9739"}`},
	} {
		var stdout, stderr bytes.Buffer
		command := NewRootCommand(Dependencies{
			Out: &stdout, ErrOut: &stderr, DaemonSocket: f.socket, IntentDir: t.TempDir(),
			LoadConfig: func(config.Options) (config.Config, error) { return config.Config{}, nil },
		})
		command.SetArgs(args)
		if err := command.Execute(); err != nil {
			t.Fatalf("%v: %v\n%s", args, err, stderr.String())
		}
	}

	var stdout, stderr bytes.Buffer
	command := NewRootCommand(Dependencies{
		In:  strings.NewReader(rpcLine(1, "resources/read", map[string]any{"uri": "sw://views/decisions"})),
		Out: &stdout, ErrOut: &stderr, DaemonSocket: f.socket, IntentDir: t.TempDir(),
		ContextName: "vsware",
		LoadConfig:  func(config.Options) (config.Config, error) { return config.Config{}, nil },
	})
	command.SetArgs([]string{"mcp", "serve"})
	if err := command.Execute(); err != nil {
		t.Fatalf("mcp serve: %v\n%s", err, stderr.String())
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.headers) == 0 {
		t.Fatal("expected MCP requests")
	}
	for i, h := range f.headers {
		if got := h.Get(contextHTTPHeader); got != "vsware" {
			t.Errorf("request %d (%v): %s=%q, want vsware", i, f.bodies[i]["method"], contextHTTPHeader, got)
		}
	}
}

func TestRelayMCPHandlesExact8MiBAndSurvivesOversizedLine(t *testing.T) {
	f := newFakeMCP(t)

	sizedLine := func(id, totalBytes int) string {
		head := `{"jsonrpc":"2.0","id":` + string(rune('0'+id)) + `,"method":"server/discover","params":{"pad":"`
		tail := `"}}`
		padLen := totalBytes - len(head) - len(tail)
		if padLen < 0 {
			t.Fatalf("invalid target size %d", totalBytes)
		}
		return head + strings.Repeat("a", padLen) + tail + "\n"
	}

	input := rpcLine(1, "server/discover", map[string]any{}) +
		sizedLine(2, maxMCPMessageBytes) +
		sizedLine(3, maxMCPMessageBytes+1) +
		rpcLine(4, "server/discover", map[string]any{})

	var stdout, stderr bytes.Buffer
	command := NewRootCommand(Dependencies{
		In: strings.NewReader(input), Out: &stdout, ErrOut: &stderr, DaemonSocket: f.socket, IntentDir: t.TempDir(),
	})
	command.SetArgs([]string{"mcp", "serve", "--profile", "ops"})
	if err := command.Execute(); err != nil {
		t.Fatalf("mcp serve failed on 8MiB/8MiB+1 input: %v\nstderr=%s", err, stderr.String())
	}

	byID := map[float64]map[string]any{}
	for _, rawLine := range strings.Split(strings.TrimSpace(stdout.String()), "\n") {
		if strings.TrimSpace(rawLine) == "" {
			continue
		}
		var resp map[string]any
		if err := json.Unmarshal([]byte(rawLine), &resp); err != nil {
			t.Fatalf("invalid JSON-RPC response %q: %v", rawLine, err)
		}
		if id, ok := resp["id"].(float64); ok {
			byID[id] = resp
		}
	}

	if len(byID) != 4 {
		t.Fatalf("expected 4 JSON-RPC answers (1, 2, 3, 4), got %d:\n%s", len(byID), stdout.String())
	}
	for _, okID := range []float64{1, 2, 4} {
		resp := byID[okID]
		if resp == nil || resp["error"] != nil {
			t.Fatalf("request id=%v should succeed, got %v", okID, resp)
		}
	}
	over := byID[3]
	errObj, _ := over["error"].(map[string]any)
	if errObj == nil || errObj["code"] != float64(-32600) || !strings.Contains(errObj["message"].(string), "8 MiB") {
		t.Fatalf("8MiB+1 request id=3 should return -32600 naming 8 MiB, got %v", over)
	}
}

func TestRelayMCPUnwrapsSSEProgressAndFinalResponse(t *testing.T) {
	// Spin up a dedicated SSE-speaking unix socket fake so we verify real HTTP Content-Type: text/event-stream handling.
	dir, err := os.MkdirTemp("/tmp", "sw-mcp-sse-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "swd.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			flusher, _ := w.(http.Flusher)
			_, _ = w.Write([]byte(": keepalive\n\n"))
			_, _ = w.Write([]byte("event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{\"progressToken\":2,\"progress\":1,\"total\":2}}\n\n"))
			if flusher != nil {
				flusher.Flush()
			}
			// Include a multi-line data block to ensure stdio receives single-line JSON.
			_, _ = w.Write([]byte("event: message\ndata: {\"jsonrpc\":\"2.0\",\ndata: \"id\":2,\ndata: \"result\":{\"content\":[{\"type\":\"text\",\"text\":\"ok\"}]}}\n\n"))
			if flusher != nil {
				flusher.Flush()
			}
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	input := rpcLine(2, "tools/call", map[string]any{
		"name":      "view.read",
		"arguments": map[string]any{"view": "compute-brief"},
		"_meta":     map[string]any{"io.modelcontextprotocol/protocolVersion": contract.MCPRevision, "progressToken": 2},
	})
	var stdout, stderr bytes.Buffer
	command := NewRootCommand(Dependencies{
		In: strings.NewReader(input), Out: &stdout, ErrOut: &stderr, DaemonSocket: sock, IntentDir: t.TempDir(),
	})
	command.SetArgs([]string{"mcp", "serve", "--profile", "coding"})
	if err := command.Execute(); err != nil {
		t.Fatalf("mcp serve SSE failed: %v\nstderr=%s", err, stderr.String())
	}

	rawLines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(rawLines) != 2 {
		t.Fatalf("expected 2 unwrapped JSON-RPC lines (progress + result), got %d:\n%s", len(rawLines), stdout.String())
	}
	for i, line := range rawLines {
		if strings.HasPrefix(line, "event:") || strings.HasPrefix(line, "data:") {
			t.Fatalf("line %d leaked raw SSE framing to stdio: %q", i, line)
		}
		var msg map[string]any
		if err := json.Unmarshal([]byte(line), &msg); err != nil {
			t.Fatalf("line %d is not valid JSON-RPC: %v (%q)", i, err, line)
		}
	}
	var progressMsg, finalMsg map[string]any
	_ = json.Unmarshal([]byte(rawLines[0]), &progressMsg)
	_ = json.Unmarshal([]byte(rawLines[1]), &finalMsg)
	if progressMsg["method"] != "notifications/progress" {
		t.Fatalf("expected first line to be notifications/progress, got %v", progressMsg)
	}
	if finalMsg["id"] != float64(2) || finalMsg["result"] == nil {
		t.Fatalf("expected second line to be final id=2 result, got %v", finalMsg)
	}
}

func TestMCPServeToolNamesSafeRewritesListAndCall(t *testing.T) {
	f := newFakeMCP(t)
	input := rpcLine(1, "tools/list", map[string]any{}) +
		rpcLine(2, "tools/call", map[string]any{"name": "workspace__read__v1", "arguments": map[string]any{"path": "README.md"}})
	var stdout, stderr bytes.Buffer
	command := NewRootCommand(Dependencies{
		In: strings.NewReader(input), Out: &stdout, ErrOut: &stderr, DaemonSocket: f.socket, IntentDir: t.TempDir(),
	})
	command.SetArgs([]string{"mcp", "serve", "--profile", "coding", "--tool-names", "safe"})
	if err := command.Execute(); err != nil {
		t.Fatalf("mcp serve --tool-names safe failed: %v\n%s", err, stderr.String())
	}

	var listNames []string
	var listDesc string
	for _, rawLine := range strings.Split(strings.TrimSpace(stdout.String()), "\n") {
		var resp map[string]any
		if err := json.Unmarshal([]byte(rawLine), &resp); err != nil {
			t.Fatalf("invalid JSON-RPC line %q: %v", rawLine, err)
		}
		if resp["id"] == float64(1) {
			res := resp["result"].(map[string]any)
			for _, item := range res["tools"].([]any) {
				tool := item.(map[string]any)
				listNames = append(listNames, tool["name"].(string))
				if tool["name"] == "workspace__read__v1" {
					listDesc = tool["description"].(string)
				}
			}
		}
	}
	if strings.Join(listNames, ",") != "workspace__read__v1,view__read" {
		t.Fatalf("tools/list names = %v, want [workspace__read__v1 view__read]", listNames)
	}
	if listDesc != "Read a file (<path>)." {
		t.Fatalf("tools/list description altered: %q", listDesc)
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	var callHeader, callBodyName string
	for i, body := range f.bodies {
		if body["method"] == "tools/call" {
			callHeader = f.headers[i].Get(contract.MCPHeaderName)
			callBodyName = body["params"].(map[string]any)["name"].(string)
		}
	}
	if callHeader != "workspace.read.v1" || callBodyName != "workspace.read.v1" {
		t.Fatalf("tools/call relayed header=%q body.params.name=%q, want workspace.read.v1 for both", callHeader, callBodyName)
	}

	// Invalid --tool-names mode is refused with SW_MCP_TOOL_NAMES before any request is relayed.
	f.headers, f.bodies = nil, nil
	stdout.Reset()
	command = NewRootCommand(Dependencies{
		In: strings.NewReader(input), Out: &stdout, ErrOut: &stderr, DaemonSocket: f.socket, IntentDir: t.TempDir(),
	})
	command.SetArgs([]string{"mcp", "serve", "--tool-names", "camel"})
	err := command.Execute()
	if errorCode(err) != "SW_MCP_TOOL_NAMES" {
		t.Fatalf("invalid --tool-names returned %v (code %q), want SW_MCP_TOOL_NAMES", err, errorCode(err))
	}
	if len(f.headers) != 0 || stdout.Len() != 0 {
		t.Fatalf("invalid --tool-names relayed %d requests: %s", len(f.headers), stdout.String())
	}
}

func TestMCPServeToolNamesAutoDetectsClient(t *testing.T) {
	cases := []struct {
		name       string
		initLine   string
		mode       string
		wantNames  string
		callIn     string
		wantCalled string
	}{
		{
			name:       "antigravity initialize switches to safe",
			initLine:   rpcLine(1, "initialize", map[string]any{"clientInfo": map[string]any{"name": "antigravity-cli", "version": "1.0"}}),
			mode:       "auto",
			wantNames:  "workspace__read__v1,view__read",
			callIn:     "workspace__read__v1",
			wantCalled: "workspace.read.v1",
		},
		{
			name:       "gemini server/discover meta switches to safe",
			initLine:   `{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"` + contract.MCPRevision + `","io.modelcontextprotocol/clientInfo":{"name":"Gemini-CLI"}}}}` + "\n",
			mode:       "auto",
			wantNames:  "workspace__read__v1,view__read",
			callIn:     "view__read",
			wantCalled: "view.read",
		},
		{
			name:       "forge keeps dotted names",
			initLine:   rpcLine(1, "initialize", map[string]any{"clientInfo": map[string]any{"name": "forge"}}),
			mode:       "auto",
			wantNames:  "workspace.read.v1,view.read",
			callIn:     "workspace.read.v1",
			wantCalled: "workspace.read.v1",
		},
		{
			name:       "opencode keeps dotted names",
			initLine:   rpcLine(1, "initialize", map[string]any{"clientInfo": map[string]any{"name": "opencode"}}),
			mode:       "auto",
			wantNames:  "workspace.read.v1,view.read",
			callIn:     "workspace.read.v1",
			wantCalled: "workspace.read.v1",
		},
		{
			name:       "dots mode ignores antigravity clientInfo and never decodes __",
			initLine:   rpcLine(1, "initialize", map[string]any{"clientInfo": map[string]any{"name": "antigravity-cli"}}),
			mode:       "dots",
			wantNames:  "workspace.read.v1,view.read",
			callIn:     "workspace__read__v1",
			wantCalled: "workspace__read__v1",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeMCP(t)
			input := tc.initLine +
				rpcLine(2, "tools/list", map[string]any{}) +
				rpcLine(3, "tools/call", map[string]any{"name": tc.callIn, "arguments": map[string]any{}})
			var stdout, stderr bytes.Buffer
			command := NewRootCommand(Dependencies{
				In: strings.NewReader(input), Out: &stdout, ErrOut: &stderr, DaemonSocket: f.socket, IntentDir: t.TempDir(),
			})
			command.SetArgs([]string{"mcp", "serve", "--tool-names", tc.mode})
			if err := command.Execute(); err != nil {
				t.Fatalf("mcp serve failed: %v\n%s", err, stderr.String())
			}

			var gotNames []string
			for _, rawLine := range strings.Split(strings.TrimSpace(stdout.String()), "\n") {
				var resp map[string]any
				if err := json.Unmarshal([]byte(rawLine), &resp); err != nil {
					t.Fatalf("invalid JSON-RPC line %q: %v", rawLine, err)
				}
				if resp["id"] == float64(2) {
					for _, item := range resp["result"].(map[string]any)["tools"].([]any) {
						gotNames = append(gotNames, item.(map[string]any)["name"].(string))
					}
				}
			}
			if got := strings.Join(gotNames, ","); got != tc.wantNames {
				t.Fatalf("tools/list names = %q, want %q", got, tc.wantNames)
			}

			f.mu.Lock()
			defer f.mu.Unlock()
			var gotHeader, gotBody string
			for i, body := range f.bodies {
				if body["method"] == "tools/call" {
					gotHeader = f.headers[i].Get(contract.MCPHeaderName)
					gotBody = body["params"].(map[string]any)["name"].(string)
				}
			}
			if gotHeader != tc.wantCalled || gotBody != tc.wantCalled {
				t.Fatalf("tools/call header=%q body=%q, want %q", gotHeader, gotBody, tc.wantCalled)
			}
		})
	}
}

var safeMCPToolNameRe = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)

// validMCPCapabilitySample generates valid dotted capability / MCP tool names
// over [a-zA-Z0-9-] segments (no "__") for deterministic testing/quick checks.
type validMCPCapabilitySample string

func (validMCPCapabilitySample) Generate(r *rand.Rand, _ int) reflect.Value {
	const (
		letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
		alnum   = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-"
	)
	segments := 1 + r.Intn(5)
	parts := make([]string, segments)
	for i := range segments {
		segLen := 1 + r.Intn(14)
		var b strings.Builder
		b.WriteByte(letters[r.Intn(len(letters))])
		for range segLen - 1 {
			b.WriteByte(alnum[r.Intn(len(alnum))])
		}
		parts[i] = b.String()
	}
	if r.Intn(2) == 0 {
		parts = append(parts, "v"+string(rune('1'+r.Intn(9))))
	}
	return reflect.ValueOf(validMCPCapabilitySample(strings.Join(parts, ".")))
}

func isASCIIAllowedToolChars(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		if !isAlpha && !isDigit && c != '.' && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

func isBijectiveSafeToolDomain(s string) bool {
	return !strings.Contains(s, "__") && !strings.Contains(s, "_.") && !strings.Contains(s, "._")
}

func TestSafeToolNameBijectionProperty(t *testing.T) {
	// 1. Exhaustively check every built-in capability in the generated registry plus view.read.
	seenRegistry := make(map[string]string, len(capability.All)+1)
	allBuiltins := append(append([]string(nil), capability.All...), "view.read")
	for _, name := range allBuiltins {
		if strings.Contains(name, "__") {
			t.Fatalf("registered capability %q unexpectedly contains '__'", name)
		}
		enc := encodeSafeMCPToolName(name)
		if !safeMCPToolNameRe.MatchString(enc) {
			t.Fatalf("encodeSafeMCPToolName(%q) = %q (len %d), does not match ^[a-zA-Z0-9_-]{1,64}$", name, enc, len(enc))
		}
		if dec := decodeSafeMCPToolName(enc); dec != name {
			t.Fatalf("round-trip failed for %q: encoded=%q decoded=%q", name, enc, dec)
		}
		if prev, exists := seenRegistry[enc]; exists && prev != name {
			t.Fatalf("collision on encoded name %q between %q and %q", enc, prev, name)
		}
		seenRegistry[enc] = name
	}

	// 2. Deterministic testing/quick property over generated valid capability names:
	// round-trip bijection, collision freedom across all generated values, and regex conformance.
	seenQuick := map[string]string{}
	cfg := &quick.Config{
		MaxCount: 500,
		Rand:     rand.New(rand.NewSource(20261206)),
	}
	err := quick.Check(func(sample validMCPCapabilitySample) bool {
		x := string(sample)
		if strings.Contains(x, "__") {
			return false
		}
		enc := encodeSafeMCPToolName(x)
		if strings.Contains(enc, ".") {
			return false
		}
		if decodeSafeMCPToolName(enc) != x {
			return false
		}
		if prev, exists := seenQuick[enc]; exists && prev != x {
			return false
		}
		seenQuick[enc] = x
		if len(enc) >= 1 && len(enc) <= 64 && !safeMCPToolNameRe.MatchString(enc) {
			return false
		}
		if len(enc) > 64 && safeMCPToolNameRe.MatchString(enc) {
			return false
		}
		return true
	}, cfg)
	if err != nil {
		t.Fatalf("bijection property failed: %v", err)
	}

	// 3. Pairwise injectivity check: encode(a) == encode(b) iff a == b.
	pairCfg := &quick.Config{
		MaxCount: 500,
		Rand:     rand.New(rand.NewSource(20261207)),
	}
	if err := quick.Check(func(a, b validMCPCapabilitySample) bool {
		return (a == b) == (encodeSafeMCPToolName(string(a)) == encodeSafeMCPToolName(string(b)))
	}, pairCfg); err != nil {
		t.Fatalf("collision-freedom property failed: %v", err)
	}
}

func FuzzSafeToolNameRoundTrip(f *testing.F) {
	// Rich seed corpus covering real capabilities, double-underscore / dot edge cases,
	// empty string, and exact 64-character / 65-character post-encoding boundaries.
	exact64Raw := "workspace." + strings.Repeat("a", 49) + ".v1" // 9 + 2 + 49 + 2 + 2 = 64 encoded bytes
	over64Raw := "workspace." + strings.Repeat("a", 50) + ".v1"  // 65 encoded bytes
	for _, seed := range []string{
		"workspace.capsule.v1",
		"kernel.operation.give-way.v1",
		"view.read",
		"a__b",
		"..",
		".",
		"",
		"a_.b",
		"a._b",
		exact64Raw,
		over64Raw,
		strings.Repeat("x", 64),
		strings.Repeat("x", 65),
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, in string) {
		enc := encodeSafeMCPToolName(in)
		dec := decodeSafeMCPToolName(enc)

		if strings.Contains(enc, ".") {
			t.Fatalf("encodeSafeMCPToolName(%q) left a dot in %q", in, enc)
		}
		if strings.Contains(dec, "__") {
			t.Fatalf("decodeSafeMCPToolName(%q) left '__' in %q", enc, dec)
		}

		// Whenever no underscore is adjacent to another underscore or a dot (which holds
		// for all Somewhere capability names, since segments use [a-z0-9-]), encode/decode
		// is an exact bijection.
		if isBijectiveSafeToolDomain(in) && dec != in {
			t.Fatalf("bijection broken for %q: encoded=%q decoded=%q", in, enc, dec)
		}

		if isASCIIAllowedToolChars(in) {
			fits64 := len(enc) >= 1 && len(enc) <= 64
			if got := safeMCPToolNameRe.MatchString(enc); got != fits64 {
				t.Fatalf("regex match for encode(%q)=%q (len %d) = %v, want %v", in, enc, len(enc), got, fits64)
			}
		}

		// Also verify JSON-RPC envelope rewriters preserve valid UTF-8 names without corrupting JSON.
		if utf8.ValidString(in) && isBijectiveSafeToolDomain(in) {
			nameJSON, err := json.Marshal(in)
			if err != nil {
				t.Fatalf("marshal %q: %v", in, err)
			}
			listResp := []byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":` + string(nameJSON) + `}]}}`)
			rewrittenList := rewriteMCPToolsListResponse(listResp, encodeSafeMCPToolName)
			var parsedList struct {
				Result struct {
					Tools []struct {
						Name string `json:"name"`
					} `json:"tools"`
				} `json:"result"`
			}
			if err := json.Unmarshal(rewrittenList, &parsedList); err != nil {
				t.Fatalf("unmarshal rewritten tools/list for %q: %v (%s)", in, err, rewrittenList)
			}
			if len(parsedList.Result.Tools) != 1 || parsedList.Result.Tools[0].Name != enc {
				t.Fatalf("tools/list tool name = %+v, want %q", parsedList.Result.Tools, enc)
			}

			encJSON, _ := json.Marshal(enc)
			callReq := []byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":` + string(encJSON) + `,"arguments":{}}}`)
			rewrittenCall := rewriteMCPToolCallName(callReq, decodeSafeMCPToolName)
			var parsedCall struct {
				Params struct {
					Name string `json:"name"`
				} `json:"params"`
			}
			if err := json.Unmarshal(rewrittenCall, &parsedCall); err != nil {
				t.Fatalf("unmarshal rewritten tools/call for %q: %v (%s)", in, err, rewrittenCall)
			}
			if parsedCall.Params.Name != in {
				t.Fatalf("tools/call decoded name = %q, want %q", parsedCall.Params.Name, in)
			}
		}
	})
}
