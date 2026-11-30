package cli

import (
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeGenerationRuntime answers status and an empty disk-generation history.
func fakeGenerationRuntime(t *testing.T) string {
	t.Helper()
	directory, err := os.MkdirTemp("", "forge-cfg-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	socket := filepath.Join(directory, "api.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	reply := func(w http.ResponseWriter, value any) {
		w.Header().Set(runtimeProtocolHeader, runtimeProtocolVersion)
		_ = json.NewEncoder(w).Encode(value)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/status", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, map[string]any{"protocol": 1, "registry_schema": 24, "capabilities": []string{runtimeDiskGenerationCap}})
	})
	mux.HandleFunc("GET /v1/disk-generations", func(w http.ResponseWriter, _ *http.Request) { reply(w, []any{}) })
	server := &http.Server{Handler: mux}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })
	return socket
}

func TestBaseStatusPrintsEachDeadSelectedGeneration(t *testing.T) {
	t.Parallel()
	dead, live := strings.Repeat("b", 32), strings.Repeat("c", 32)
	var out strings.Builder
	summary := baseSummary{Generations: []baseGenerationLiveness{
		{GenerationID: live, Stage: "ready", Live: true, PublicationID: strings.Repeat("d", 32)},
		{GenerationID: dead, Stage: "ready", Missing: []baseGenerationObject{{Role: "volume", ID: strings.Repeat("e", 32), GUID: "77"}}},
	}}
	if err := writeGenerationLiveness(&out, summary); err != nil {
		t.Fatal(err)
	}
	want := "generation " + live + ": live (published base " + strings.Repeat("d", 32) + ")\nDEAD generation " + dead + " has lost its storage: missing volume " + strings.Repeat("e", 32) + " (GUID 77)\n"
	if out.String() != want {
		t.Fatalf("got %q\nwant %q", out.String(), want)
	}
}

func TestConfigValidateWarnsAboutGenerationsTheRuntimeDoesNotKnow(t *testing.T) {
	home := t.TempDir()
	socket := fakeGenerationRuntime(t)
	unknown := strings.Repeat("a", 32)
	writeGlobalConfig(t, home, "[firecracker]\nsocket = \""+socket+"\"\nimported_base_generations = [\""+unknown+"\"]\n")
	stdout, stderr, err := executeConfig(t, home, nil, "config", "validate")
	if err != nil || !strings.HasPrefix(stdout, "configuration valid") {
		t.Fatalf("stdout=%q err=%v", stdout, err)
	}
	if !strings.Contains(stderr, "sw: warning: firecracker.imported_base_generations names generation "+unknown+", which the host runtime does not know") {
		t.Fatalf("no warning for an unknown generation: %q", stderr)
	}
	stdout, _, err = executeConfig(t, home, nil, "config", "validate", "--output", "json")
	var report configValidation
	if err != nil || json.Unmarshal([]byte(stdout), &report) != nil || !report.Valid || len(report.Warnings) != 1 {
		t.Fatalf("structured report lacks the warning: %q %v", stdout, err)
	}

	// Without a runtime, validate stays offline and silent.
	writeGlobalConfig(t, home, "[firecracker]\nsocket = \""+filepath.Join(t.TempDir(), "absent.sock")+"\"\nimported_base_generations = [\""+unknown+"\"]\n")
	if _, stderr, err := executeConfig(t, home, nil, "config", "validate"); err != nil || stderr != "" {
		t.Fatalf("an absent runtime changed validation: %q %v", stderr, err)
	}
}
