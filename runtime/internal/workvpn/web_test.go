package workvpn

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract/contracttest"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

type webFixture struct {
	mu       sync.Mutex
	now      time.Time
	requests []Request
	status   Status
	// answer, when set, replaces the service's reply.
	answer func(Request) (Response, error)
	server *httptest.Server
	store  WebStore
}

func newWebFixture(t *testing.T) *webFixture {
	t.Helper()
	f := &webFixture{now: time.Date(2026, 10, 30, 9, 0, 0, 0, time.UTC), status: Status{Protocol: Protocol, State: "needs-code", AttemptID: "attempt-1", Desired: true}}
	f.store = WebStore{Path: t.TempDir() + "/web.json"}
	w := WebServer{Store: f.store, Now: func() time.Time { f.mu.Lock(); defer f.mu.Unlock(); return f.now },
		Control: func(_ context.Context, r Request) (Response, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.requests = append(f.requests, r)
			if f.answer != nil {
				return f.answer(r)
			}
			return Response{Status: f.status}, nil
		},
		Health: func(context.Context) Health {
			return Health{VPNDNS: "ok", Services: map[string]string{"sw-vpnd": "active"}}
		},
		Infrastructure: func(context.Context) contract.Infrastructure {
			machine := "e2-micro"
			return contract.Infrastructure{Provider: contract.InfrastructureProviderGcp, Project: "forge-work-vpn", Zone: "europe-west2-a", State: contract.InfrastructureStateRunning, MachineType: &machine}
		}}
	f.server = httptest.NewServer(w.Handler())
	t.Cleanup(f.server.Close)
	return f
}

// reply is a finished response; the helper closes the body before returning it.
type reply struct {
	StatusCode int
	Header     http.Header
	cookies    []*http.Cookie
}

func (r reply) Cookies() []*http.Cookie { return r.cookies }

func (f *webFixture) do(t *testing.T, method, path, body, cookie, login string, header bool) (reply, map[string]any) {
	t.Helper()
	request, err := http.NewRequest(method, f.server.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if header {
		request.Header.Set(requestHeader, "1")
	}
	if login != "" {
		request.Header.Set(loginHeader, login)
	}
	if cookie != "" {
		request.AddCookie(&http.Cookie{Name: deviceCookie, Value: cookie})
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	var data map[string]any
	_ = json.NewDecoder(response.Body).Decode(&data)
	return reply{StatusCode: response.StatusCode, Header: response.Header, cookies: response.Cookies()}, data
}

func cookieFrom(r reply) string {
	for _, c := range r.Cookies() {
		if c.Name == deviceCookie {
			return c.Value
		}
	}
	return ""
}

func TestPairingIsSingleUseExpiresAndLimitsGuesses(t *testing.T) {
	f := newWebFixture(t)
	const me = "owner@example.com"
	code, err := f.store.StartPairing("oneplus", f.now)
	if err != nil {
		t.Fatal(err)
	}
	if r, _ := f.do(t, "POST", "/api/pair", `{"code":"`+code+`"}`, "", "", true); r.StatusCode != http.StatusForbidden {
		t.Fatal("pairing without a Tailscale Serve login was accepted")
	}
	if r, _ := f.do(t, "POST", "/api/pair", `{"code":"`+code+`"}`, "", me, false); r.StatusCode != http.StatusForbidden {
		t.Fatal("pairing without the request header was accepted")
	}
	if r, _ := f.do(t, "POST", "/api/pair", `{"code":"WRONG-CODE0"}`, "", me, true); r.StatusCode != http.StatusForbidden {
		t.Fatal("a wrong code paired a device")
	}
	r, data := f.do(t, "POST", "/api/pair", `{"code":"`+strings.ToLower(code)+`"}`, "", me, true)
	token := cookieFrom(r)
	if r.StatusCode != http.StatusOK || token == "" || data["device"] != "oneplus" {
		t.Fatalf("valid code did not pair: %d %v", r.StatusCode, data)
	}
	for _, c := range r.Cookies() {
		if c.Name == deviceCookie && (!c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteStrictMode) {
			t.Fatal("device cookie is not HttpOnly, Secure and SameSite=Strict")
		}
	}
	if r, _ := f.do(t, "POST", "/api/pair", `{"code":"`+code+`"}`, "", me, true); r.StatusCode != http.StatusForbidden {
		t.Fatal("a pairing code worked twice")
	}
	state, _ := f.store.Read()
	if strings.Contains(mustJSON(t, state), token) || strings.Contains(mustJSON(t, state), code) {
		t.Fatal("the credential or pairing code was stored in clear")
	}

	code, _ = f.store.StartPairing("laptop", f.now)
	for range pairingMaxFailures {
		f.do(t, "POST", "/api/pair", `{"code":"WRONG-CODE0"}`, "", me, true)
	}
	if r, _ := f.do(t, "POST", "/api/pair", `{"code":"`+code+`"}`, "", me, true); r.StatusCode != http.StatusForbidden {
		t.Fatal("the right code still worked after too many wrong guesses")
	}
	code, _ = f.store.StartPairing("laptop", f.now)
	f.mu.Lock()
	f.now = f.now.Add(pairingLifetime + time.Second)
	f.mu.Unlock()
	if r, _ := f.do(t, "POST", "/api/pair", `{"code":"`+code+`"}`, "", me, true); r.StatusCode != http.StatusForbidden {
		t.Fatal("an expired pairing code worked")
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// paired returns a device credential for login.
func (f *webFixture) paired(t *testing.T, login string) string {
	t.Helper()
	code, _ := f.store.StartPairing("oneplus", f.now)
	r, _ := f.do(t, "POST", "/api/pair", `{"code":"`+code+`"}`, "", login, true)
	return cookieFrom(r)
}

func (f *webFixture) raw(t *testing.T, method, path, body, cookie, login string) (int, []byte) {
	t.Helper()
	request, err := http.NewRequest(method, f.server.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set(requestHeader, "1")
	request.Header.Set(loginHeader, login)
	request.AddCookie(&http.Cookie{Name: deviceCookie, Value: cookie})
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	data, _ := io.ReadAll(response.Body)
	return response.StatusCode, data
}

func TestControllerAPIRequiresAPairedDeviceAndPassesCodesThrough(t *testing.T) {
	f := newWebFixture(t)
	const me = "owner@example.com"
	token := f.paired(t, me)

	for _, c := range []struct{ cookie, login, why string }{
		{"", me, "without a device credential"},
		{token, "someone@example.com", "for a different Tailscale login"},
		{token, "", "without Tailscale Serve"},
	} {
		if r, data := f.do(t, "GET", "/v1/vpn", "", c.cookie, c.login, false); r.StatusCode != http.StatusUnauthorized || data["contract_version"] != float64(contract.ContractVersionV9) {
			t.Fatalf("state was readable %s: %d %v", c.why, r.StatusCode, data)
		}
	}
	r, data := f.do(t, "GET", "/v1/vpn", "", token, me, false)
	if r.StatusCode != http.StatusOK || data["state"] != "needs-code" || data["attempt_id"] != "attempt-1" {
		t.Fatalf("state: %d %v", r.StatusCode, data)
	}
	if r, _ := f.do(t, "POST", "/v1/vpn/connect", `{"attempt_id":"attempt-1","code":"123456"}`, token, me, false); r.StatusCode != http.StatusForbidden {
		t.Fatal("a code was accepted without the request header")
	}
	if r, _ := f.do(t, "POST", "/v1/vpn/connect", `{"attempt_id":"attempt-1","code":" 123456 "}`, token, me, true); r.StatusCode != http.StatusOK {
		t.Fatal("code submission failed")
	}
	f.mu.Lock()
	last := f.requests[len(f.requests)-1]
	f.mu.Unlock()
	if last.Action != "code" || last.AttemptID != "attempt-1" || last.Code != "123456" || last.Protocol != Protocol {
		t.Fatalf("code request = %+v", last)
	}
	devices, _ := f.store.Devices()
	if err := f.store.Revoke(devices[0].ID); err != nil {
		t.Fatal(err)
	}
	if r, _ := f.do(t, "GET", "/v1/vpn", "", token, me, false); r.StatusCode != http.StatusUnauthorized {
		t.Fatal("a revoked device still worked")
	}
	for _, old := range []string{"/api/state", "/api/code", "/api/connect"} {
		if r, _ := f.do(t, "GET", old, "", token, me, false); r.StatusCode == http.StatusOK {
			t.Fatalf("the retired %s still answers", old)
		}
	}
	if r, _ := f.do(t, "GET", "/", "", "", "", false); r.Header.Get("Content-Security-Policy") == "" || r.StatusCode != http.StatusOK {
		t.Fatal("the page lacks its security headers")
	}
}

// The HTTP API and the CLI print the same contract documents for the same state.
func TestHTTPAPIMatchesTheCLISamplesAndTheContract(t *testing.T) {
	schemas := contracttest.Schemas(t)
	f := newWebFixture(t)
	const me = "owner@example.com"
	token := f.paired(t, me)
	same := func(t *testing.T, got []byte, sample string) {
		t.Helper()
		var a, b any
		if json.Unmarshal(got, &a) != nil || json.Unmarshal(contracttest.Sample(t, sample), &b) != nil || !reflect.DeepEqual(a, b) {
			t.Fatalf("HTTP %s differs from the CLI sample %s", got, sample)
		}
	}

	f.status = Status{Protocol: Protocol, State: "needs-code", AttemptID: "a1b2c3", Desired: true, WorkAccess: "not-verified"}
	status, body := f.raw(t, "GET", "/v1/vpn", "", token, me)
	contracttest.Check(t, schemas, "VPNStatus", body)
	if status != http.StatusOK {
		t.Fatalf("GET /v1/vpn = %d", status)
	}
	same(t, body, "vpn-needs-code")

	status, body = f.raw(t, "GET", "/v1/gateway", "", token, me)
	contracttest.Check(t, schemas, "GatewayStatus", body)
	if status != http.StatusOK || !strings.Contains(string(body), `"vpn_reachable":true`) {
		t.Fatalf("GET /v1/gateway = %d %s", status, body)
	}

	f.answer = func(r Request) (Response, error) {
		if r.Action == "code" {
			return Response{Status: Status{Protocol: Protocol, State: "needs-code", AttemptID: "newer", Desired: true}, Error: StaleAttempt}, nil
		}
		return Response{Status: f.status}, nil
	}
	status, body = f.raw(t, "POST", "/v1/vpn/connect", `{"attempt_id":"a1b2c3","code":"123456"}`, token, me)
	contracttest.Check(t, schemas, "ErrorResponse", body)
	if status != http.StatusConflict || !strings.Contains(string(body), `"code":"attempt-superseded"`) || !strings.Contains(string(body), `"attempt_id":"newer"`) {
		t.Fatalf("stale code = %d %s", status, body)
	}

	f.answer = func(Request) (Response, error) { return Response{}, errors.New("socket closed") }
	status, body = f.raw(t, "GET", "/v1/vpn", "", token, me)
	contracttest.Check(t, schemas, "ErrorResponse", body)
	if status != http.StatusServiceUnavailable || !strings.Contains(string(body), `"code":"gateway-unreachable"`) {
		t.Fatalf("unreachable = %d %s", status, body)
	}
	status, body = f.raw(t, "GET", "/v1/gateway", "", token, me)
	contracttest.Check(t, schemas, "GatewayStatus", body)
	if status != http.StatusOK || !strings.Contains(string(body), `"vpn_reachable":false`) {
		t.Fatalf("gateway without the VPN = %d %s", status, body)
	}

	f.answer = nil
	for _, c := range []struct{ path, body, action string }{
		{"/v1/vpn/connect", "", "connect"},
		{"/v1/vpn/disconnect", "", "disconnect"},
	} {
		status, body = f.raw(t, "POST", c.path, c.body, token, me)
		contracttest.Check(t, schemas, "VPNStatus", body)
		f.mu.Lock()
		last := f.requests[len(f.requests)-1].Action
		f.mu.Unlock()
		if status != http.StatusOK || last != c.action {
			t.Fatalf("%s = %d, service got %s", c.path, status, last)
		}
	}
	for _, bad := range []string{`{"code":`, `{"code":"` + strings.Repeat("9", 5000) + `"}`} {
		status, body = f.raw(t, "POST", "/v1/vpn/connect", bad, token, me)
		contracttest.Check(t, schemas, "ErrorResponse", body)
		if status != http.StatusBadRequest {
			t.Fatalf("bad body of %d bytes = %d", len(bad), status)
		}
	}
}

func TestNotifierSendsOneAlertPerChangeAndRecovery(t *testing.T) {
	store := WebStore{Path: t.TempDir() + "/web.json"}
	if _, err := store.SetAlerts(true); err != nil {
		t.Fatal(err)
	}
	states := []Status{{State: "connected", Desired: true}, {State: "needs-code", Desired: true}, {State: "needs-code", Desired: true}, {State: "authenticating", Desired: true}, {State: "connected", Desired: true}, {State: "disconnected", Desired: false}}
	var mu sync.Mutex
	var sent []string
	i := 0
	ctx, cancel := context.WithCancel(context.Background())
	n := Notifier{Store: store, Interval: time.Millisecond,
		Control: func(context.Context, Request) (Response, error) {
			mu.Lock()
			defer mu.Unlock()
			if i >= len(states) {
				cancel()
				return Response{Status: states[len(states)-1]}, nil
			}
			i++
			return Response{Status: states[i-1]}, nil
		},
		Send: func(_ context.Context, topic, message string) error {
			mu.Lock()
			defer mu.Unlock()
			if !strings.HasPrefix(topic, "forge-vpn-") {
				t.Errorf("topic %q", topic)
			}
			sent = append(sent, message)
			return nil
		}}
	n.Run(ctx)
	mu.Lock()
	defer mu.Unlock()
	if len(sent) != 2 || !strings.Contains(sent[0], "fresh code") || !strings.Contains(sent[1], "connected again") {
		t.Fatalf("alerts = %q", sent)
	}
	for _, m := range sent {
		if strings.Contains(m, ".ts.net") || strings.Contains(m, "acme.example") {
			t.Fatalf("alert %q names an internal host", m)
		}
	}
}

func TestEnsureServeNeverReplacesAnotherConfiguration(t *testing.T) {
	for current, wantSet := range map[string]bool{"{}": true, "": true, `{"Web":{"x:443":{"Handlers":{"/":{"Proxy":"http://127.0.0.1:8471"}}}}}`: false, `{"TCP":{"22":{}}}`: false} {
		r := &runner.Keyed{Replies: map[string]runner.KeyedReply{"tailscale serve status --json": runner.Stdout(current), "tailscale serve --bg": runner.Stdout("")}}
		err := ensureServe(context.Background(), r)
		set := false
		for _, c := range r.Snapshot() {
			set = set || (len(c.Args) > 1 && c.Args[1] == "--bg")
		}
		if set != wantSet {
			t.Errorf("serve %q: set=%v, want %v (err %v)", current, set, wantSet, err)
		}
		if current == `{"TCP":{"22":{}}}` && err == nil {
			t.Error("a foreign Serve configuration was not reported")
		}
	}
}

func TestWebStateFileIsPrivate(t *testing.T) {
	store := WebStore{Path: t.TempDir() + "/web.json"}
	if _, err := store.StartPairing("phone", time.Now()); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(store.Path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("state file mode %v, err %v", info.Mode().Perm(), err)
	}
	if _, err := store.StartPairing("<script>", time.Now()); err == nil {
		t.Fatal("a device name with markup was accepted")
	}
}

// The Content-Security-Policy blocks inline styles and scripts, so the page must load
// both from served files, or browsers show it unstyled.
func TestPageLoadsStylesAndScriptFromServedFiles(t *testing.T) {
	page, err := webFiles.ReadFile("web/index.html")
	if err != nil {
		t.Fatal(err)
	}
	if regexp.MustCompile(`<style|\sstyle=|<script>|\son[a-z]+=`).Match(page) {
		t.Error("index.html has an inline style or script, which the CSP blocks")
	}
	handler := WebServer{}.Handler()
	for path, kind := range map[string]string{"/app.css": "text/css", "/app.js": "text/javascript"} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK || !strings.HasPrefix(rec.Header().Get("Content-Type"), kind) {
			t.Errorf("%s = %d %s", path, rec.Code, rec.Header().Get("Content-Type"))
		}
	}
}
