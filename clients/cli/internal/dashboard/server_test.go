package dashboard

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

type snapshots struct{}

func (snapshots) Snapshot(context.Context) (FleetSnapshot, error) { return FleetSnapshot{}, nil }

type benchFixture struct {
	Workbench
	mutations int
}

func (b *benchFixture) Detail(context.Context, string, string) (MachineDetail, error) {
	return MachineDetail{Machine: MachineRecord{Name: "int-1", State: "stopped"}}, nil
}
func (b *benchFixture) Component(context.Context, string, string, string, string) error {
	b.mutations++
	return nil
}
func (b *benchFixture) Wake(context.Context, string, string) (WakeResult, error) {
	b.mutations++
	return WakeResult{State: "running"}, nil
}
func (b *benchFixture) Setup(context.Context, string) (SetupPlan, error) {
	return SetupPlan{Steps: []SetupStep{{Title: "Install Firecracker", Command: "forge host setup --step bootstrap --apply --yes"}}}, nil
}
func TestFeatureCompositionAndActionApproval(t *testing.T) {
	source := &benchFixture{}
	server, err := New(Options{Fleet: snapshots{}, Workbench: source})
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/", "/hosts/lab/machines/firecracker%2Fint-1", "/setup?host=lab", "/static/machines/main.js", "/static/logs/client.js", "/static/app.css", "/api/workbench/lab/int-1"} {
		recorder := httptest.NewRecorder()
		server.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7070"+path, nil))
		if recorder.Code != http.StatusOK {
			t.Fatalf("%s returned %d: %s", path, recorder.Code, recorder.Body.String())
		}
	}
	if source.mutations != 0 {
		t.Fatal("passive reads changed a machine")
	}
	for _, scenario := range []struct {
		method, host, origin, site string
		approved                   bool
		status                     int
	}{
		{http.MethodGet, "127.0.0.1:7070", "", "", false, http.StatusNotFound},
		{http.MethodPost, "127.0.0.1:7070", "", "", false, http.StatusForbidden},
		{http.MethodPost, "127.0.0.1:7070", "http://evil.invalid", "cross-site", true, http.StatusForbidden},
		{http.MethodPost, "rebind.example:7070", "http://rebind.example:7070", "same-origin", true, http.StatusForbidden},
		{http.MethodPost, "127.0.0.1:7070", "http://127.0.0.1:7070", "same-origin", true, http.StatusOK},
	} {
		request := httptest.NewRequest(scenario.method, "http://"+scenario.host+"/api/workbench/lab/int-1/wake", nil)
		if scenario.approved {
			request.Header.Set("X-Sw-Action", "1")
		}
		request.Header.Set("Origin", scenario.origin)
		request.Header.Set("Sec-Fetch-Site", scenario.site)
		recorder := httptest.NewRecorder()
		server.ServeHTTP(recorder, request)
		if recorder.Code != scenario.status {
			t.Fatalf("%+v returned %d: %s", scenario, recorder.Code, recorder.Body.String())
		}
	}
	if source.mutations != 1 {
		t.Fatalf("unapproved mutations=%d", source.mutations)
	}
}

func TestDashboardRejectsDNSRebindingAndSetsSecurityHeaders(t *testing.T) {
	source := &benchFixture{}
	server, err := New(Options{Fleet: snapshots{}, Workbench: source})
	if err != nil {
		t.Fatal(err)
	}

	// DNS-rebound GET /api/fleet must be refused with 403.
	rebindGet := httptest.NewRecorder()
	getReq := httptest.NewRequest(http.MethodGet, "http://rebind.example:7070/api/fleet", nil)
	getReq.Header.Set("Origin", "http://rebind.example:7070")
	server.ServeHTTP(rebindGet, getReq)
	if rebindGet.Code != http.StatusForbidden {
		t.Fatalf("DNS-rebound GET /api/fleet status=%d body=%s", rebindGet.Code, rebindGet.Body.String())
	}

	// DNS-rebound POST action with matching Origin and X-Sw-Action must be refused with 403.
	rebindPost := httptest.NewRecorder()
	postReq := httptest.NewRequest(http.MethodPost, "http://rebind.example:7070/api/workbench/lab/int-1/wake", nil)
	postReq.Header.Set("Origin", "http://rebind.example:7070")
	postReq.Header.Set("X-Sw-Action", "1")
	server.ServeHTTP(rebindPost, postReq)
	if rebindPost.Code != http.StatusForbidden || source.mutations != 0 {
		t.Fatalf("DNS-rebound POST status=%d mutations=%d body=%s", rebindPost.Code, source.mutations, rebindPost.Body.String())
	}

	// Loopback GET / succeeds and includes CSP + security headers.
	okRec := httptest.NewRecorder()
	server.ServeHTTP(okRec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7070/", nil))
	if okRec.Code != http.StatusOK {
		t.Fatalf("loopback GET / status=%d", okRec.Code)
	}
	for header, want := range map[string]string{
		"Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'",
		"X-Frame-Options":         "DENY",
		"X-Content-Type-Options":  "nosniff",
		"Referrer-Policy":         "no-referrer",
	} {
		if got := okRec.Header().Get(header); got != want {
			t.Fatalf("%s=%q, want %q", header, got, want)
		}
	}

	// Explicitly allowed tailnet host is accepted, while other hosts remain forbidden.
	server.AllowHosts("dash.tailnet.ts.net")
	tailRec := httptest.NewRecorder()
	server.ServeHTTP(tailRec, httptest.NewRequest(http.MethodGet, "https://dash.tailnet.ts.net/", nil))
	if tailRec.Code != http.StatusOK {
		t.Fatalf("allowlisted tailnet GET / status=%d", tailRec.Code)
	}
}
func TestDashboardJavaScriptSyntax(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node is optional for Go-only test hosts")
	}
	files, err := filepath.Glob("features/*/assets/*.js")
	if err != nil {
		t.Fatal(err)
	}
	nested, err := filepath.Glob("features/*/assets/static/*.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range append(files, nested...) {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		command := exec.Command(node, "--check", "--input-type=module")
		command.Stdin = strings.NewReader(string(data))
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v\n%s", path, err, output)
		}
	}
}

// The dashboard serves no contract route: an app reads forged's Views and sends it Intents.
func TestNoContractIsServedUnderV1(t *testing.T) {
	server, err := New(Options{Fleet: snapshots{}})
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/v1/gateway", "/v1/vpn", "/v1/machines", "/v1/vpn/placement"} {
		recorder := httptest.NewRecorder()
		server.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7070"+path, nil))
		if recorder.Code == http.StatusOK && strings.Contains(recorder.Body.String(), `"contract_version"`) {
			t.Fatalf("%s: %d %q", path, recorder.Code, recorder.Body.String())
		}
	}
}

func TestFleetConvergenceWebPageSuite(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node is optional for Go-only test hosts")
	}
	testFile := filepath.Join("..", "..", "..", "web", "page.test.mjs")
	if _, err := os.Stat(testFile); err != nil {
		t.Skipf("web test suite not present at %s", testFile)
	}
	command := exec.Command(node, "--test", testFile)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("%s: %v\n%s", testFile, err, output)
	}
}
