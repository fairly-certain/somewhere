package cli

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
)

func registerMachineEnrollCapabilities(t *testing.T, f *twelveVerbFakeDaemon) {
	t.Helper()
	f.registerStrictSchema(t, capability.MachineEnrollV1, "idempotent_write", map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"required":             []any{"name", "path"},
		"properties": map[string]any{
			"name":   map[string]any{"type": "string", "minLength": float64(1)},
			"path":   map[string]any{"type": "string", "minLength": float64(1)},
			"realm":  map[string]any{"type": "string"},
			"routes": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
		},
	})
	f.registerStrictSchema(t, capability.MachineDetachV1, "idempotent_write", map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"required":             []any{"name"},
		"properties": map[string]any{
			"name": map[string]any{"type": "string", "minLength": float64(1)},
		},
	})
}

func TestMachineEnrollAndDetachCommands(t *testing.T) {
	f := startTwelveVerbFakeDaemon(t)
	registerMachineEnrollCapabilities(t, f)
	mountFakeTailscaleStatus(f, func(w http.ResponseWriter) {
		f.writeJSON(w, http.StatusOK, map[string]any{
			"backend_state": "Running",
			"dns_name":      "actuallymaybe-linux.taile1200.ts.net.",
		})
	})

	tmpDir := t.TempDir()
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(tmpDir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	subDir := filepath.Join(tmpDir, "fe-a")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	wantAbs, err := filepath.Abs("./fe-a")
	if err != nil {
		t.Fatal(err)
	}

	f.opResult = map[string]any{
		"machine":     "fe-a",
		"root":        wantAbs,
		"generation":  3,
		"isolation":   "network_only",
		"mode":        "enrolled",
		"realm":       "team",
		"routes_file": "/state/routes/fe-a",
	}

	stdout, _, err := f.run(
		nil,
		"machine", "enroll", "./fe-a",
		"--name", "fe-a",
		"--realm", "team",
		"--route", "web=30000",
		"--route", "api 4000 host=localhost",
	)
	if err != nil {
		t.Fatalf("machine enroll failed: %v", err)
	}
	if len(f.submitted) != 1 || f.submitted[0].Capability != capability.MachineEnrollV1 {
		t.Fatalf("expected machine.enroll.v1, got %+v", f.submitted)
	}
	args := f.submitted[0].Arguments
	if args["name"] != "fe-a" || args["path"] != wantAbs || args["realm"] != "team" {
		t.Fatalf("unexpected enroll args: %+v", args)
	}
	gotRoutes, ok := args["routes"].([]any)
	if !ok {
		t.Fatalf("expected routes array, got %T (%+v)", args["routes"], args["routes"])
	}
	wantRoutes := []any{"web 30000", "api 4000 host=localhost"}
	if !reflect.DeepEqual(gotRoutes, wantRoutes) {
		t.Fatalf("routes = %+v, want %+v", gotRoutes, wantRoutes)
	}
	for _, want := range []string{
		"enrolled fe-a at " + wantAbs,
		"generation 3",
		"[realm team]",
		"(routes: /state/routes/fe-a)",
		"URL:       http://web--fe-a.team.sw.localhost:7480/",
		"Tailscale: http://web--fe-a.actuallymaybe-linux.team.sw.localhost:7480/",
		"URL:       http://api--fe-a.team.sw.localhost:7480/",
		"Tailscale: http://api--fe-a.actuallymaybe-linux.team.sw.localhost:7480/",
		"Detach:    sw machine detach fe-a (preserves files on disk)",
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("machine enroll output missing %q:\n%s", want, stdout)
		}
	}

	jsonOut, _, err := f.run(nil, "machine", "enroll", "./fe-a", "--name", "fe-a", "-o", "json")
	if err != nil {
		t.Fatalf("machine enroll -o json failed: %v", err)
	}
	var enrolled cliEnrollResult
	if err := json.Unmarshal([]byte(jsonOut), &enrolled); err != nil {
		t.Fatalf("invalid enroll JSON: %v\n%s", err, jsonOut)
	}
	if enrolled.Machine != "fe-a" || enrolled.Root != wantAbs || enrolled.Generation != 3 {
		t.Fatalf("unexpected enroll JSON payload: %+v", enrolled)
	}

	// Client-side validation refuses bad names and routes before submission.
	for _, badArgs := range [][]string{
		{"machine", "enroll", "./fe-a", "--name", "BAD_NAME"},
		{"machine", "enroll", "./fe-a", "--name", "fe-a", "--route", "web=80"},
		{"machine", "enroll", "./fe-a", "--name", "fe-a", "--route", "BadSvc=3000"},
		{"machine", "enroll", "./fe-a", "--name", "fe-a", "--route", "web--api=3000"},
		{"machine", "enroll", "./fe-a", "--name", "fe-a", "--route", "web 3000 host=bogus"},
		{"machine", "enroll", "./fe-a", "--name", "fe-a", "--route", "web"},
		{"machine", "enroll", "./fe-a", "--name", "fe-a", "--realm", "BAD_REALM"},
	} {
		if _, _, err := f.run(nil, badArgs...); err == nil {
			t.Fatalf("expected validation error for %v", badArgs)
		}
	}

	f.opResult = map[string]any{
		"machine":         "fe-a",
		"root":            wantAbs,
		"generation":      3,
		"detached":        true,
		"files_preserved": true,
	}
	detachOut, _, err := f.run(nil, "machine", "detach", "fe-a")
	if err != nil {
		t.Fatalf("machine detach failed: %v", err)
	}
	if len(f.submitted) != 3 || f.submitted[2].Capability != capability.MachineDetachV1 {
		t.Fatalf("expected machine.detach.v1, got %+v", f.submitted)
	}
	if f.submitted[2].Arguments["name"] != "fe-a" {
		t.Fatalf("unexpected detach args: %+v", f.submitted[2].Arguments)
	}
	if !strings.Contains(detachOut, "detached fe-a (files preserved at "+wantAbs+")") {
		t.Fatalf("unexpected detach output: %q", detachOut)
	}

	detachJSON, _, err := f.run(nil, "machine", "detach", "fe-a", "-o", "json")
	if err != nil {
		t.Fatalf("machine detach -o json failed: %v", err)
	}
	var detached cliDetachResult
	if err := json.Unmarshal([]byte(detachJSON), &detached); err != nil {
		t.Fatalf("invalid detach JSON: %v\n%s", err, detachJSON)
	}
	if !detached.Detached || !detached.FilesPreserved || detached.Machine != "fe-a" {
		t.Fatalf("unexpected detach JSON payload: %+v", detached)
	}

	// Decode failures and missing required fields fail loudly instead of fabricating output.
	for _, badResult := range []map[string]any{
		nil,
		{"machine": "fe-a", "root": wantAbs, "generation": "bad"},
		{"machine": "fe-a", "root": wantAbs},
		{"machine": "fe-a", "generation": 1},
		{"root": wantAbs, "generation": 1},
	} {
		f.opResult = badResult
		if _, _, err := f.run(nil, "machine", "enroll", "./fe-a", "--name", "fe-a"); err == nil {
			t.Fatalf("expected enroll decode error for result %+v", badResult)
		}
		if _, _, err := f.run(nil, "machine", "detach", "fe-a"); err == nil {
			t.Fatalf("expected detach decode error for result %+v", badResult)
		}
	}
}

func TestMachineDetachHintsForObservedAndMissing(t *testing.T) {
	f := startTwelveVerbFakeDaemon(t)
	registerMachineEnrollCapabilities(t, f)
	localName := localHostName(config.Config{})

	f.views["endpoints"] = []map[string]any{
		{"current": map[string]any{
			"key":               localName + "/_observed/fe-master/web",
			"authority":         localName,
			"provider_instance": "_observed",
			"machine":           "fe-master",
			"service":           "web",
			"port":              30000,
			"protocol":          "http",
			"state":             "observed",
			"observed":          true,
		}},
		{"current": map[string]any{
			"key":               localName + "/_observed/fe-master/api",
			"authority":         localName,
			"provider_instance": "_observed",
			"machine":           "fe-master",
			"service":           "api",
			"port":              30001,
			"protocol":          "http",
			"state":             "observed",
			"observed":          true,
		}},
	}
	f.intentHook = func(_ contract.Intent) (contract.OperationState, map[string]any) {
		return contract.OperationStateFailed, map[string]any{
			"error": map[string]any{
				"code":    "failed",
				"reason":  "SW_MACHINE_NOT_FOUND",
				"message": "no enrolled hostdir machine fe-master",
			},
		}
	}

	_, _, err := f.run(nil, "machine", "detach", "fe-master")
	if err == nil {
		t.Fatal("expected SW_MACHINE_NOT_FOUND error")
	}
	var ce *clierror.Error
	if !errors.As(err, &ce) || ce.Code != "SW_MACHINE_NOT_FOUND" {
		t.Fatalf("expected SW_MACHINE_NOT_FOUND, got %v", err)
	}
	for _, want := range []string{
		"fe-master is an observed ingress port attachment, not an enrolled hostdir folder",
		"sw ingress detach fe-master api",
		"sw ingress detach fe-master web",
	} {
		if !strings.Contains(ce.Hint, want) {
			t.Fatalf("expected hint containing %q, got %q", want, ce.Hint)
		}
	}

	f.views["endpoints"] = []map[string]any{}
	f.intentHook = func(_ contract.Intent) (contract.OperationState, map[string]any) {
		return contract.OperationStateFailed, map[string]any{
			"error": map[string]any{
				"code":    "failed",
				"reason":  "SW_PROVIDER_TARGET_ABSENT",
				"message": "missing hostdir machine ghost",
			},
		}
	}
	_, _, err = f.run(nil, "machine", "detach", "ghost")
	if err == nil {
		t.Fatal("expected SW_PROVIDER_TARGET_ABSENT error")
	}
	if !errors.As(err, &ce) || ce.Code != "SW_PROVIDER_TARGET_ABSENT" {
		t.Fatalf("expected SW_PROVIDER_TARGET_ABSENT, got %v", err)
	}
	for _, want := range []string{"sw machine list", "sw ingress list", "sw ingress detach <name> <service>"} {
		if !strings.Contains(ce.Hint, want) {
			t.Fatalf("expected fallback hint containing %q, got %q", want, ce.Hint)
		}
	}
}
