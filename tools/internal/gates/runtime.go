package gates

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// RuntimeMachine is one machine a fake runtime holds.
type RuntimeMachine struct {
	ID, Name, State string
}

// Runtime is a fake sw-machined on a Unix socket, which the harness's Firecracker
// instance reaches through its own client. It answers the status, observations, generation
// clones (none), launch history, start and stop as the exchanges recorded from the real
// runtime under providers/compute/firecracker/testdata/runtime do, and it lives in the test
// process, so what it performed outlasts a killed daemon.
type Runtime struct {
	Socket string

	mu       sync.Mutex
	status   json.RawMessage
	template map[string]any
	machines map[string]map[string]any
	launches []map[string]any
	starts   int
	// onStart, when set, runs after a start's effect and before its answer, and may hold
	// the answer as a killed daemon never reads it.
	onStart func(id string)
	server  *http.Server
}

// recorded is a recorded exchange's response body.
func recorded(tb testing.TB, name string) json.RawMessage {
	tb.Helper()
	_, file, _, _ := runtime.Caller(0)
	path := filepath.Join(filepath.Dir(file), "..", "..", "..", "providers", "compute", "firecracker", "testdata", "runtime", name+".json")
	data, err := os.ReadFile(path) // #nosec G304 -- the repository's own fixture.
	if err != nil {
		tb.Fatal(err)
	}
	var exchange struct {
		Response struct {
			Body json.RawMessage `json:"body"`
		} `json:"response"`
	}
	if err := json.Unmarshal(data, &exchange); err != nil {
		tb.Fatal(err)
	}
	return exchange.Response.Body
}

// StartRuntime serves a fake runtime holding machines until the test ends.
func StartRuntime(tb testing.TB, machines ...RuntimeMachine) *Runtime {
	tb.Helper()
	dir := ShortDir(tb, "fr")
	r := &Runtime{Socket: filepath.Join(dir, "api.sock"), status: recorded(tb, "status"), machines: map[string]map[string]any{}}
	var stopped struct {
		Machines []map[string]any `json:"machines"`
	}
	if err := json.Unmarshal(recorded(tb, "observations-stopped"), &stopped); err != nil {
		tb.Fatal(err)
	}
	for _, o := range stopped.Machines {
		if spec, _ := o["machine"].(map[string]any)["spec"].(map[string]any); spec["name"] == "int-0002" {
			r.template = o
		}
	}
	if r.template == nil {
		tb.Fatal("the recorded observations hold no scratch machine")
	}
	for _, m := range machines {
		o := r.copy(r.template)
		machine := o["machine"].(map[string]any)
		machine["id"] = m.ID
		machine["spec"].(map[string]any)["name"] = m.Name
		o["state"], o["desired"], o["journal_updated_at"] = m.State, m.State, now()
		r.machines[m.ID] = o
	}
	listener, err := (&net.ListenConfig{}).Listen(context.Background(), "unix", r.Socket)
	if err != nil {
		tb.Fatal(err)
	}
	r.server = &http.Server{Handler: http.HandlerFunc(r.serve), ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = r.server.Serve(listener) }()
	tb.Cleanup(func() { _ = r.server.Close() })
	return r
}

func now() string { return time.Now().UTC().Format(time.RFC3339Nano) }

func (r *Runtime) copy(value map[string]any) map[string]any {
	data, _ := json.Marshal(value)
	var out map[string]any
	_ = json.Unmarshal(data, &out)
	return out
}

// OnStart sets what runs after each start's effect and before its answer.
func (r *Runtime) OnStart(hook func(id string)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.onStart = hook
}

// Starts is how many starts the runtime performed.
func (r *Runtime) Starts() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.starts
}

// State is the machine id's observed state.
func (r *Runtime) State(id string) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	state, _ := r.machines[id]["state"].(string)
	return state
}

func answer(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Sw-Runtime-Protocol", "1")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func refuse(w http.ResponseWriter, status int, code, message string) {
	answer(w, status, map[string]string{"code": code, "message": message})
}

func (r *Runtime) serve(w http.ResponseWriter, q *http.Request) {
	if q.Header.Get("X-Sw-Runtime-Protocol") != "1" {
		refuse(w, http.StatusUpgradeRequired, "protocol-mismatch", "client and runtime protocols differ")
		return
	}
	switch {
	case q.Method == http.MethodGet && q.URL.Path == "/v1/status":
		answer(w, http.StatusOK, r.status)
	case q.Method == http.MethodGet && q.URL.Path == "/v1/observations":
		r.mu.Lock()
		machines := make([]map[string]any, 0, len(r.machines))
		for _, o := range r.machines {
			machines = append(machines, r.copy(o))
		}
		r.mu.Unlock()
		at := now()
		answer(w, http.StatusOK, map[string]any{"started_at": at, "completed_at": at, "machines": machines, "totals": map[string]any{}})
	case q.Method == http.MethodGet && q.URL.Path == "/v1/generation-clones":
		// No machine of the fake runtime is a clone of a published base: the gates
		// configure every machine they manage.
		answer(w, http.StatusOK, []any{})
	case q.Method == http.MethodGet && q.URL.Path == "/v1/launches/page":
		r.mu.Lock()
		attempts := append([]map[string]any{}, r.launches...)
		r.mu.Unlock()
		answer(w, http.StatusOK, map[string]any{"attempts": attempts, "through": len(attempts)})
	case q.Method == http.MethodPost && strings.HasPrefix(q.URL.Path, "/v1/machines/"):
		id, verb, _ := strings.Cut(strings.TrimPrefix(q.URL.Path, "/v1/machines/"), "/")
		switch verb {
		case "start":
			var body struct {
				RequestID string `json:"request_id"`
			}
			if err := json.NewDecoder(q.Body).Decode(&body); err != nil || body.RequestID == "" {
				refuse(w, http.StatusBadRequest, "invalid-cold-machine-request", "expected a typed cold machine request")
				return
			}
			launch, status := r.start(id, body.RequestID)
			if status != http.StatusOK {
				refuse(w, status, "machine-not-found", "machine not found")
				return
			}
			r.mu.Lock()
			hook := r.onStart
			r.mu.Unlock()
			if hook != nil {
				hook(id)
			}
			answer(w, http.StatusOK, launch)
		case "stop":
			receipt, status := r.stop(id)
			if status != http.StatusOK {
				refuse(w, status, "machine-not-found", "machine not found")
				return
			}
			answer(w, http.StatusOK, receipt)
		default:
			refuse(w, http.StatusNotFound, "not-found", "no such route")
		}
	default:
		refuse(w, http.StatusNotFound, "not-found", "no such route")
	}
}

// start performs a start under request, or answers the launch it already made.
func (r *Runtime) start(id, request string) (map[string]any, int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, l := range r.launches {
		if l["request_id"] == request && l["machine_id"] == id {
			return l, http.StatusOK
		}
	}
	o, ok := r.machines[id]
	if !ok {
		return nil, http.StatusNotFound
	}
	if o["state"] == "running" {
		for _, l := range r.launches {
			if l["id"] == o["attempt_id"] {
				return l, http.StatusOK
			}
		}
	}
	at := now()
	launch := map[string]any{
		"id": fmt.Sprintf("%032x", len(r.launches)+1), "machine_id": id, "request_id": request, "actor_uid": os.Getuid(),
		"mode": "machine", "stage": "running", "desired": "running", "created_at": at, "updated_at": at,
		"process": map[string]any{"control_ready": true, "guest_boot_id": fmt.Sprintf("boot-%d", len(r.launches)+1)},
	}
	r.launches = append(r.launches, launch)
	o["state"], o["desired"], o["stage"], o["attempt_id"], o["journal_updated_at"] = "running", "running", "running", launch["id"], at
	r.starts++
	return launch, http.StatusOK
}

// stop performs a stop, or answers that the machine is already stopped.
func (r *Runtime) stop(id string) (map[string]any, int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	o, ok := r.machines[id]
	if !ok {
		return nil, http.StatusNotFound
	}
	if o["state"] == "stopped" {
		return map[string]any{"machine_id": id}, http.StatusOK
	}
	o["state"], o["desired"], o["stage"], o["journal_updated_at"] = "stopped", "stopped", "stopped", now()
	receipt := map[string]any{"machine_id": id}
	for _, l := range r.launches {
		if l["id"] == o["attempt_id"] {
			l["stage"], l["desired"] = "stopped", "stopped"
			receipt["launch"] = l
		}
	}
	return receipt, http.StatusOK
}
