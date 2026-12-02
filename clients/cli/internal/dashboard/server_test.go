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
		server.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, path, nil))
		if recorder.Code != http.StatusOK {
			t.Fatalf("%s returned %d: %s", path, recorder.Code, recorder.Body.String())
		}
	}
	if source.mutations != 0 {
		t.Fatal("passive reads changed a machine")
	}
	for _, scenario := range []struct {
		method, origin, site string
		approved             bool
		status               int
	}{
		{http.MethodGet, "", "", false, http.StatusNotFound},
		{http.MethodPost, "", "", false, http.StatusForbidden},
		{http.MethodPost, "http://evil.invalid", "cross-site", true, http.StatusForbidden},
		{http.MethodPost, "http://example.com", "same-origin", true, http.StatusOK},
	} {
		request := httptest.NewRequest(scenario.method, "http://example.com/api/workbench/lab/int-1/wake", nil)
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
		server.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, path, nil))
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
