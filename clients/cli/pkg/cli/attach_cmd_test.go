package cli

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
)

func registerAttachTestCapabilities(t *testing.T, f *twelveVerbFakeDaemon) {
	t.Helper()
	registerMachineEnrollCapabilities(t, f)
	registerIngressCapabilities(t, f)
	f.enableCapability(capability.IngressListenersObserveV1)
}

func chdirTemp(t *testing.T, dirName string) string {
	t.Helper()
	base := t.TempDir()
	dir := filepath.Join(base, dirName)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })
	return canonicalPath(dir)
}

func TestAttachEnrollsAndAttachesWithTailscaleAndKeys(t *testing.T) {
	f := startTwelveVerbFakeDaemon(t)
	registerAttachTestCapabilities(t, f)
	mux := f.server.Handler.(*http.ServeMux)
	mux.HandleFunc("GET /v1/intents/{key}", func(w http.ResponseWriter, _ *http.Request) {
		f.writeJSON(w, http.StatusNotFound, map[string]any{"error": map[string]any{"code": "failed", "reason": "SW_UNKNOWN_KEY", "message": "Unknown key"}})
	})
	mountFakeTailscaleStatus(f, func(w http.ResponseWriter) {
		f.writeJSON(w, http.StatusOK, map[string]any{
			"backend_state": "Running",
			"dns_name":      "actuallymaybe-linux.taile1200.ts.net.",
		})
	})

	cwd := chdirTemp(t, "My_Web App")
	f.views["machines"] = []map[string]any{}
	f.intentHook = func(in contract.Intent) (contract.OperationState, map[string]any) {
		switch in.Capability {
		case capability.MachineEnrollV1:
			return contract.OperationStateSucceeded, map[string]any{
				"machine":    in.Arguments["name"],
				"root":       in.Arguments["path"],
				"generation": 1,
				"isolation":  "network_only",
				"mode":       "enrolled",
			}
		case capability.IngressAttachV1:
			ep := map[string]any{
				"key":               "workstation/_observed/my-web-app/web",
				"authority":         "workstation",
				"provider_instance": "_observed",
				"machine":           in.Arguments["machine"],
				"service":           in.Arguments["service"],
				"port":              in.Arguments["port"],
				"protocol":          "http",
				"host_rewrite":      in.Arguments["host_rewrite"],
				"state":             "observed",
				"incarnation":       "inc-42",
				"exposure":          "local-only",
				"observed":          true,
			}
			return contract.OperationStateSucceeded, map[string]any{
				"endpoint":  ep,
				"endpoints": []map[string]any{ep},
				"mux_port":  7480,
			}
		default:
			return contract.OperationStateFailed, map[string]any{"error": "unexpected capability " + in.Capability}
		}
	}

	out, _, err := f.run(nil, "attach", ":5173", "--key", "demo-attach")
	if err != nil {
		t.Fatalf("sw attach :5173 failed: %v", err)
	}
	if len(f.submitted) != 2 {
		t.Fatalf("expected 2 intents (enroll + attach), got %d: %+v", len(f.submitted), f.submitted)
	}
	if f.submitted[0].Capability != capability.MachineEnrollV1 {
		t.Fatalf("first intent = %s, want %s", f.submitted[0].Capability, capability.MachineEnrollV1)
	}
	if f.submitted[0].Key != "demo-attach-enroll" {
		t.Fatalf("enroll key = %q, want demo-attach-enroll", f.submitted[0].Key)
	}
	if f.submitted[0].Arguments["name"] != "my-web-app" || f.submitted[0].Arguments["path"] != cwd {
		t.Fatalf("unexpected enroll args: %+v (want path=%q)", f.submitted[0].Arguments, cwd)
	}
	if f.submitted[1].Capability != capability.IngressAttachV1 {
		t.Fatalf("second intent = %s, want %s", f.submitted[1].Capability, capability.IngressAttachV1)
	}
	if f.submitted[1].Key != "demo-attach-attach" {
		t.Fatalf("attach key = %q, want demo-attach-attach", f.submitted[1].Key)
	}
	if f.submitted[1].Arguments["machine"] != "my-web-app" ||
		f.submitted[1].Arguments["service"] != "web" ||
		f.submitted[1].Arguments["port"] != float64(5173) ||
		f.submitted[1].Arguments["host_rewrite"] != "localhost" {
		t.Fatalf("unexpected attach args: %+v", f.submitted[1].Arguments)
	}
	for _, want := range []string{
		"Enrolled my-web-app at " + cwd + " (generation 1)",
		"http://web--my-web-app.sw.localhost:7480/ -> 127.0.0.1:5173 (incarnation inc-42)",
		"Tailscale: http://web--my-web-app.actuallymaybe-linux.sw.localhost:7480/",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("sw attach output missing %q:\n%s", want, out)
		}
	}

	// JSON output shape.
	f.submitted = nil
	jsonOut, _, err := f.run(nil, "attach", ":5173", "--json")
	if err != nil {
		t.Fatalf("sw attach --json failed: %v", err)
	}
	var parsed attachCommandResult
	if err := json.Unmarshal([]byte(jsonOut), &parsed); err != nil {
		t.Fatalf("invalid sw attach --json output: %v\n%s", err, jsonOut)
	}
	if !parsed.Enrolled || parsed.Machine != "my-web-app" || parsed.Service != "web" || parsed.Port != 5173 {
		t.Fatalf("unexpected attach JSON result: %+v", parsed)
	}
	if parsed.LocalURL != "http://web--my-web-app.sw.localhost:7480/" ||
		parsed.TailscaleURL != "http://web--my-web-app.actuallymaybe-linux.sw.localhost:7480/" ||
		parsed.Incarnation != "inc-42" {
		t.Fatalf("unexpected URLs/incarnation in attach JSON: %+v", parsed)
	}
}

func TestAttachSkipsEnrollWhenDirectoryAlreadyEnrolled(t *testing.T) {
	f := startTwelveVerbFakeDaemon(t)
	registerAttachTestCapabilities(t, f)
	localName := localHostName(config.Config{})
	cwd := chdirTemp(t, "fe-checkout")

	// Symlink alias to verify EvalSymlinks matching.
	linkPath := filepath.Join(t.TempDir(), "fe-link")
	if err := os.Symlink(cwd, linkPath); err != nil {
		t.Fatal(err)
	}

	f.views["machines"] = []map[string]any{
		// Remote peer with matching name must be ignored.
		{
			"owner": "other-peer",
			"current": map[string]any{
				"machine":           "hostdir/fe-checkout",
				"provider_instance": "hostdir",
				"metadata":          map[string]any{"root": linkPath},
			},
		},
		// Local enrolled folder under a custom name pointing at cwd.
		{
			"owner": localName,
			"current": map[string]any{
				"machine":           "hostdir/existing-fe",
				"provider_instance": "hostdir",
				"metadata":          map[string]any{"root": linkPath},
				"fleet":             map[string]any{"name": "existing-fe", "provider": "hostdir"},
			},
		},
	}

	ep := map[string]any{
		"key":               localName + "/_observed/existing-fe/web",
		"authority":         localName,
		"provider_instance": "_observed",
		"machine":           "existing-fe",
		"service":           "web",
		"port":              5173,
		"protocol":          "http",
		"host_rewrite":      "localhost",
		"state":             "observed",
		"observed":          true,
	}
	f.opResult = map[string]any{
		"endpoint":  ep,
		"endpoints": []map[string]any{ep},
		"mux_port":  7480,
	}

	out, _, err := f.run(nil, "attach", "5173")
	if err != nil {
		t.Fatalf("sw attach 5173 failed: %v", err)
	}
	if len(f.submitted) != 1 || f.submitted[0].Capability != capability.IngressAttachV1 {
		t.Fatalf("expected only ingress.attach.v1 (skipping enroll), got %+v", f.submitted)
	}
	if f.submitted[0].Arguments["machine"] != "existing-fe" {
		t.Fatalf("expected reused enrolled folder name existing-fe, got %+v", f.submitted[0].Arguments)
	}
	if !strings.Contains(out, "Folder existing-fe is already enrolled") ||
		!strings.Contains(out, "http://web--existing-fe.sw.localhost:7480/ -> 127.0.0.1:5173") {
		t.Fatalf("unexpected output:\n%s", out)
	}
}

func TestAttachNoEnrollCustomNameAndValidation(t *testing.T) {
	f := startTwelveVerbFakeDaemon(t)
	registerAttachTestCapabilities(t, f)
	_ = chdirTemp(t, "ignored")

	ep := map[string]any{
		"key":               "workstation/_observed/custom/api",
		"authority":         "workstation",
		"provider_instance": "_observed",
		"machine":           "custom",
		"service":           "api",
		"port":              5173,
		"protocol":          "http",
		"host_rewrite":      "preserve",
		"state":             "observed",
		"observed":          true,
	}
	f.opResult = map[string]any{
		"endpoint":  ep,
		"endpoints": []map[string]any{ep},
		"mux_port":  7480,
	}

	out, _, err := f.run(nil, "attach", ":5173", "--no-enroll", "--name", "custom", "--service", "api", "--host-rewrite", "preserve")
	if err != nil {
		t.Fatalf("sw attach --no-enroll failed: %v", err)
	}
	if len(f.submitted) != 1 || f.submitted[0].Capability != capability.IngressAttachV1 {
		t.Fatalf("expected only ingress.attach.v1, got %+v", f.submitted)
	}
	if f.submitted[0].Arguments["machine"] != "custom" ||
		f.submitted[0].Arguments["service"] != "api" ||
		f.submitted[0].Arguments["host_rewrite"] != "preserve" {
		t.Fatalf("unexpected attach args: %+v", f.submitted[0].Arguments)
	}
	if strings.Contains(out, "Enrolled") || !strings.Contains(out, "http://api--custom.sw.localhost:7480/") {
		t.Fatalf("unexpected output:\n%s", out)
	}

	// Client-side validation errors.
	for _, badArgs := range [][]string{
		{"attach", "80"},
		{"attach", ":1023"},
		{"attach", "65536"},
		{"attach", "notaport"},
		{"attach", ":5173", "--host-rewrite", "invalid"},
		{"attach", ":5173", "--service", "BadSvc"},
		{"attach", ":5173", "--name", "BAD_NAME"},
		{"attach", ":5173", "--realm", "BAD_REALM"},
		{"attach", ":5173", "--key", "bad:key"},
		{"attach", ":5173", "--key", strings.Repeat("a", 122)},
	} {
		if _, _, err := f.run(nil, badArgs...); err == nil {
			t.Fatalf("expected validation error for %v", badArgs)
		}
	}

	if got := sanitizeMachineName("___"); got != "app" {
		t.Fatalf("sanitizeMachineName(___) = %q, want app", got)
	}
	if got := sanitizeMachineName(strings.Repeat("A", 80)); len(got) != 63 {
		t.Fatalf("sanitizeMachineName long len = %d, want 63", len(got))
	}
}

func TestIngressListenersTableAndJSON(t *testing.T) {
	f := startTwelveVerbFakeDaemon(t)
	registerAttachTestCapabilities(t, f)

	f.opResult = map[string]any{
		"authority": "linux-ws",
		"listeners": []map[string]any{
			{
				"port":             5173,
				"pid":              1234,
				"process_name":     "node",
				"cwd":              "/home/dev/fe-app",
				"incarnation":      "inc-1",
				"attached":         true,
				"attached_machine": "fe-app",
				"attached_service": "web",
			},
			{
				"port":         8080,
				"pid":          5678,
				"process_name": "python3",
				"cwd":          "/home/dev/api",
				"incarnation":  "inc-2",
				"attached":     false,
			},
		},
	}

	out, _, err := f.run(nil, "ingress", "listeners")
	if err != nil {
		t.Fatalf("ingress listeners failed: %v", err)
	}
	if len(f.submitted) != 1 || f.submitted[0].Capability != capability.IngressListenersObserveV1 {
		t.Fatalf("expected %s, got %+v", capability.IngressListenersObserveV1, f.submitted)
	}
	for _, want := range []string{
		"PORT", "PID", "PROCESS", "ATTACHED", "CWD",
		"5173", "1234", "node", "web--fe-app", "/home/dev/fe-app",
		"8080", "5678", "python3", "-", "/home/dev/api",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("ingress listeners output missing %q:\n%s", want, out)
		}
	}

	jsonOut, _, err := f.run(nil, "ingress", "listeners", "--json")
	if err != nil {
		t.Fatalf("ingress listeners --json failed: %v", err)
	}
	var parsed ingressListenersObserved
	if err := json.Unmarshal([]byte(jsonOut), &parsed); err != nil {
		t.Fatalf("invalid ingress listeners --json output: %v\n%s", err, jsonOut)
	}
	if parsed.Authority != "linux-ws" || len(parsed.Listeners) != 2 || !parsed.Listeners[0].Attached || parsed.Listeners[1].Attached {
		t.Fatalf("unexpected listeners JSON: %+v", parsed)
	}

	f.opResult = map[string]any{
		"authority": "linux-ws",
		"listeners": []map[string]any{},
	}
	emptyOut, _, err := f.run(nil, "ingress", "listeners")
	if err != nil {
		t.Fatalf("ingress listeners (empty) failed: %v", err)
	}
	if emptyOut != "No local listening TCP ports (>= 1024) found.\n" {
		t.Fatalf("unexpected empty listeners output: %q", emptyOut)
	}
}
