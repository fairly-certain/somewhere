package baserefresh

import (
	"encoding/json"
	"errors"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/fairly-certain/somewhere/runtime/internal/machined"
)

func TestBuilderBootEpochRequiresTerminalHistoryAndSurvivesLostReply(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("ordinary host account required")
	}
	uid := os.Getuid()
	if uid < 0 || int64(uid) > math.MaxUint32 {
		t.Fatal("host UID is outside the runtime range")
	}
	actor := uint32(uid)
	directory, err := os.MkdirTemp("", "forge-base-boot-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	w, err := openWorkspace(filepath.Join(directory, "workflow"))
	if err != nil {
		t.Fatal(err)
	}
	defer w.close()
	if err := w.create(fixtureIntent(t, directory, strings.Repeat("8", 32))); err != nil {
		t.Fatal(err)
	}
	machineID := strings.Repeat("9", 32)
	first := requestID(w.intent.ID, "builder-start-0")
	second := requestID(w.intent.ID, "builder-start-1")
	var mu sync.Mutex
	stage, activeKey := "running", first
	lost := false
	var requests []string
	handler := http.NewServeMux()
	handler.HandleFunc("GET /v1/status", func(out http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(out).Encode(machined.Status{Protocol: 1, RegistrySchema: 68, Capabilities: []string{"cold-machine-lifecycle"}})
	})
	handler.HandleFunc("GET /v1/launches", func(out http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		// Native observations are declared at this SDK boundary. This test owns
		// the host epoch/acknowledgement contract, not physical VMM inactivity.
		_ = json.NewEncoder(out).Encode([]machined.LaunchAttempt{{MachineID: machineID, ActorUID: actor, RequestID: activeKey, Stage: stage}})
	})
	handler.HandleFunc("POST /v1/machines/"+machineID+"/start", func(out http.ResponseWriter, q *http.Request) {
		var request machined.MachineStartRequest
		if err := json.NewDecoder(q.Body).Decode(&request); err != nil {
			t.Error(err)
			out.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		requests = append(requests, request.RequestID)
		if request.RequestID == first {
			out.WriteHeader(http.StatusServiceUnavailable)
			_, _ = out.Write([]byte(`{"code":"launch-observation-required","message":"unknown native observation"}`))
			return
		}
		var persisted progress
		if err := readJSON(w.operation, "progress.json", 0o600, &persisted); err != nil || persisted.BuilderBootEpoch != 1 || request.RequestID != second {
			t.Error("epoch was not committed before start", request, persisted.BuilderBootEpoch, err)
			out.WriteHeader(http.StatusConflict)
			return
		}
		stage, activeKey = "running", second
		if !lost {
			lost = true
			connection, _, err := out.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			_ = connection.Close()
			return
		}
		attempt := machined.LaunchAttempt{ID: strings.Repeat("a", 32), MachineID: machineID, Mode: "machine", Stage: "running", RequestID: second}
		attempt.Plan.MachineID, attempt.Plan.ReviewID = machineID, attempt.ID
		attempt.Plan.Network = &machined.LaunchNetwork{}
		attempt.Process.ControlReady = true
		_ = json.NewEncoder(out).Encode(attempt)
	})
	socket := filepath.Join(directory, "api.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(out http.ResponseWriter, request *http.Request) {
		out.Header().Set("X-Sw-Runtime-Protocol", "1")
		handler.ServeHTTP(out, request)
	})}
	t.Cleanup(func() { _ = server.Close() })
	go func() {
		if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			t.Error(err)
		}
	}()
	client := machined.NewClient(socket)
	defer client.Close()
	op := operator{workspace: w, client: client}
	builder := machined.BuilderStorage{Machine: machined.Machine{ID: machineID}}
	if err := op.ensureBuilderRunning(t.Context(), builder); err == nil || !strings.Contains(err.Error(), "launch-observation-required") || w.progress.BuilderBootEpoch != 0 {
		t.Fatal("observation error advanced the boot epoch", err)
	}
	mu.Lock()
	stage = "stopped"
	mu.Unlock()
	startErr := op.ensureBuilderRunning(t.Context(), builder)
	mu.Lock()
	hadLost := lost
	mu.Unlock()
	if startErr == nil || !hadLost || w.progress.BuilderBootEpoch != 1 {
		t.Fatal("lost committed start was not retained", startErr)
	}
	if err := op.ensureBuilderRunning(t.Context(), builder); err != nil || w.progress.BuilderBootEpoch != 1 {
		t.Fatal("retry selected another boot after the lost reply", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(requests) != 3 || requests[0] != first || requests[1] != second || requests[2] != second {
		t.Fatal("boot request identities were not stable", requests)
	}
}
