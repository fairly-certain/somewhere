package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
)

// renewingCodeDaemon holds one vpn.profile.connect.v1 Operation that has waited long enough
// for its code request to be renewed, as the VPN engine renews it every two minutes.
type renewingCodeDaemon struct {
	mu       sync.Mutex
	attempts int      // the newest attempt; every earlier one is in the journal and superseded
	renewOn  int      // renew once as this attempt's answer arrives; 0 never does
	answered []string // attempt=code of every answer, in order
	settled  bool
	events   []string // the cancellation and the new connect, in order
	fresh    bool     // a new connect replaced the one that waited, and read its own code
}

const (
	renewingOp = "op_01J00000000000000000000009"
	freshOp    = "op_01J0000000000000000000000A"
)

func (d *renewingCodeDaemon) interaction(attempt int) map[string]any {
	return map[string]any{
		"attempt": fmt.Sprintf("attempt-%d", attempt), "kind": "code_entry", "subject": "vpn:work",
		"account": "work", "purpose": fmt.Sprintf("Enter the code (request %d)", attempt), "place": "app",
	}
}

func (d *renewingCodeDaemon) operation() map[string]any {
	op := map[string]any{"id": renewingOp, "capability": capability.VpnProfileConnectV1, "state": "waiting"}
	if d.fresh {
		op["id"] = freshOp
	}
	if d.settled {
		op["state"] = "succeeded"
		op["result"] = map[string]any{"summary": "connected", "profile": map[string]any{"id": "work", "driver": "openvpn", "state": "connected"}}
	}
	return op
}

func (d *renewingCodeDaemon) start(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "forge-code-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "sw-api.sock")
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	schema := map[string]any{"type": "object", "properties": map[string]any{"id": map[string]any{"type": "string"}}}
	digest, err := kernel.DigestOf(schema)
	if err != nil {
		t.Fatal(err)
	}
	reply := func(w http.ResponseWriter, status int, body map[string]any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(body)
	}
	view := func(name string, rows func() []map[string]any) func(http.ResponseWriter, *http.Request) {
		return func(w http.ResponseWriter, _ *http.Request) {
			d.mu.Lock()
			defer d.mu.Unlock()
			reply(w, http.StatusOK, map[string]any{"view": name, "arguments": map[string]string{"daemon": "dmn_01"}, "rows": rows()})
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/daemon", view("daemon", func() []map[string]any { return []map[string]any{} }))
	mux.HandleFunc("GET /v1/views/registry", view("registry", func() []map[string]any {
		return []map[string]any{
			{"capability": capability.VpnProfileConnectV1, "schema_in": digest},
			{"capability": answerCapability, "schema_in": digest},
			{"capability": kernel.CapabilityCancel, "schema_in": digest},
		}
	}))
	mux.HandleFunc("GET /v1/schemas/{digest}", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, http.StatusOK, map[string]any{"digest": digest, "dialect": "https://json-schema.org/draft/2020-12/schema", "schema": schema})
	})
	mux.HandleFunc("GET /v1/views/decisions", view("decisions", func() []map[string]any {
		if d.settled {
			return []map[string]any{}
		}
		return []map[string]any{{
			"action": capability.VpnProfileConnectV1, "operation": renewingOp, "tree_root": renewingOp,
			"answer_key": fmt.Sprintf("attempt-%d", d.attempts), "interaction": d.interaction(d.attempts),
		}}
	}))
	mux.HandleFunc("GET /v1/operations/{id}", func(w http.ResponseWriter, _ *http.Request) {
		d.mu.Lock()
		defer d.mu.Unlock()
		reply(w, http.StatusOK, d.operation())
	})
	mux.HandleFunc("GET /v1/operations/{id}/events", func(w http.ResponseWriter, r *http.Request) {
		sent := 0
		for _, from := range []string{r.Header.Get("Last-Event-ID"), r.URL.Query().Get("after")} {
			if n, err := strconv.Atoi(from[strings.LastIndex(from, ":")+1:]); err == nil {
				sent = n
			}
		}
		w.Header().Set("Content-Type", "text/event-stream")
		for r.Context().Err() == nil {
			d.mu.Lock()
			attempts, settled := d.attempts, d.settled
			d.mu.Unlock()
			for ; sent < attempts; sent++ {
				data, _ := json.Marshal(map[string]any{
					"kind": "admitted", "intent": "wait", "interaction": d.interaction(sent + 1),
					"subjects": []map[string]any{{"subject": fmt.Sprintf("attempt:%s/attempt-%d", renewingOp, sent+1)}},
				})
				_, _ = fmt.Fprintf(w, "id: dmn_01:1:%d\nevent: admitted\ndata: %s\n\n", sent+1, data)
			}
			if settled {
				_, _ = fmt.Fprintf(w, "id: dmn_01:1:%d\nevent: settled\ndata: {\"state\":\"succeeded\"}\n\n", sent+1)
				return
			}
			_ = http.NewResponseController(w).Flush()
			select {
			case <-r.Context().Done():
			case <-time.After(5 * time.Millisecond): // ok(time): paces the fake's event stream
			}
		}
	})
	mux.HandleFunc("POST /v1/operations/{id}/intents", func(w http.ResponseWriter, r *http.Request) {
		var in contract.Intent
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			t.Errorf("decode the answer: %v", err)
			return
		}
		d.mu.Lock()
		defer d.mu.Unlock()
		if in.Capability == kernel.CapabilityCancel {
			d.events = append(d.events, "cancel "+r.PathValue("id"))
			reply(w, http.StatusAccepted, d.operation())
			return
		}
		d.answered = append(d.answered, fmt.Sprintf("%s=%v", in.Key, in.Arguments["code"]))
		if d.renewOn == d.attempts {
			d.attempts++
			d.renewOn = 0
		}
		if in.Key != fmt.Sprintf("attempt-%d", d.attempts) {
			reply(w, http.StatusConflict, map[string]any{"error": map[string]any{
				"code": contract.ErrorCodeAttemptSuperseded, "reason": "SW_INTENT_ATTEMPT_SUPERSEDED", "message": "a newer attempt is waiting",
			}})
			return
		}
		d.settled = true
		reply(w, http.StatusAccepted, d.operation())
	})
	mux.HandleFunc("POST /v1/intents", func(w http.ResponseWriter, _ *http.Request) {
		d.mu.Lock()
		defer d.mu.Unlock()
		d.events = append(d.events, "connect")
		d.fresh, d.settled = true, true
		reply(w, http.StatusAccepted, d.operation())
	})
	srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return sock
}

// A person sent a good code to a request that had waited half an hour. sw answered the first
// of its twenty renewals, was refused, and threw the code away unused.
func TestVPNConnectAnswersTheNewestCodeRequest(t *testing.T) {
	for _, tc := range []struct {
		name    string
		renewOn int
		args    []string
		want    []string
		fails   bool
	}{
		{name: "joined after nineteen renewals", want: []string{"attempt-20=123456"}},
		{name: "renewed as the code arrives", renewOn: 20, want: []string{"attempt-20=123456", "attempt-21=123456"}},
		{name: "an app that named its request is told", renewOn: 20, args: []string{"--attempt", "attempt-20"}, want: []string{"attempt-20=123456"}, fails: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			daemon := &renewingCodeDaemon{attempts: 20, renewOn: tc.renewOn}
			var stdout, stderr bytes.Buffer
			root := NewRootCommand(Dependencies{DaemonSocket: daemon.start(t), IntentDir: t.TempDir(), Out: &stdout, ErrOut: &stderr})
			root.SetIn(strings.NewReader("123456\n"))
			root.SetArgs(append([]string{"vpn", "connect", "work", "--code-stdin"}, tc.args...))
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			err := root.ExecuteContext(ctx)
			if (err != nil) != tc.fails {
				t.Fatalf("connect: %v\n%s%s", err, stdout.String(), stderr.String())
			}
			daemon.mu.Lock()
			defer daemon.mu.Unlock()
			if !slices.Equal(daemon.answered, tc.want) {
				t.Fatalf("answered %v, want %v", daemon.answered, tc.want)
			}
			if !tc.fails && !strings.Contains(stderr.String(), "(request 20)") {
				t.Fatalf("the prompt was not the newest request's: %s", stderr.String())
			}
		})
	}
}

// Someone dismissed the password manager's prompt, then ran connect again. sw went back to the
// request that was waiting for a typed code, so the prompt could not come back for five minutes.
func TestVPNConnectWithoutACodeStartsAfresh(t *testing.T) {
	daemon := &renewingCodeDaemon{attempts: 1}
	var stdout, stderr bytes.Buffer
	root := NewRootCommand(Dependencies{DaemonSocket: daemon.start(t), IntentDir: t.TempDir(), Out: &stdout, ErrOut: &stderr})
	root.SetArgs([]string{"vpn", "connect", "work"})
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if err := root.ExecuteContext(ctx); err != nil {
		t.Fatalf("connect: %v\n%s%s", err, stdout.String(), stderr.String())
	}
	daemon.mu.Lock()
	defer daemon.mu.Unlock()
	if want := []string{"cancel " + renewingOp, "connect"}; !slices.Equal(daemon.events, want) {
		t.Fatalf("got %v, want %v", daemon.events, want)
	}
}
