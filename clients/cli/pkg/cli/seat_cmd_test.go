package cli

import (
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

const seatTestPairURI = "sw://pair?daemon=dmn_01HOST&token=tok_abc&tls_pin=1bec18cfd00b89c7f29cee164f3c4a5e2c0b9b54d336be597263e633dff249d9&addrs=100.64.1.10:7443,192.168.1.42:7443&iroh=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855&relays=https://relay-eu.example.org"

type seatRequest struct {
	method, path string
	body         map[string]any
}

// serveSeat answers /v1/devices/seat/* on f, recording each request's method, path and body.
func serveSeat(t *testing.T, f *fakeForged) func() []seatRequest {
	t.Helper()
	var (
		mu   sync.Mutex
		seen []seatRequest
	)
	f.extraHandler = func(w http.ResponseWriter, r *http.Request) bool {
		if !strings.HasPrefix(r.URL.Path, "/v1/devices/seat/") {
			return false
		}
		raw, _ := io.ReadAll(r.Body)
		body := map[string]any{}
		_ = json.Unmarshal(raw, &body)
		mu.Lock()
		seen = append(seen, seatRequest{r.Method, r.URL.Path, body})
		mu.Unlock()
		var answer any
		switch r.URL.Path {
		case seatListPath:
			// swd's canonical answer (seat_admin.rs seat_list).
			answer = map[string]any{
				"locked":      false,
				"locked_down": false,
				"grants": []any{
					map[string]any{"grant_id": "grant_01", "principal_id": "p256:" + strings.Repeat("ab", 32), "principal_kind": "device",
						"target_seat": "host", "capabilities": map[string]any{"view": true, "input": true, "clipboard_read": false,
							"clipboard_write": false, "diagnostics_stress": false},
						"presence": "standing_unattended", "context_kind": "personal", "active": true, "lease_expires_at_unix_s": 1796832000},
					map[string]any{"grant_id": "grant_00", "principal_id": "dmn_01PEER", "principal_kind": "daemon",
						"target_seat": "machine:dev", "capabilities": map[string]any{"view": true},
						"presence": "ask_authority", "context_kind": "org", "active": false, "revoked_at_unix_s": 1796831000,
						"lease_expires_at_unix_s": 1796832000},
				},
				"relay_descriptor": map[string]any{"urls": []any{}},
			}
		case seatPairPath:
			answer = map[string]any{"pair_uri": seatTestPairURI, "expires_at_unix_s": 4102444800}
		case seatLockdownPath:
			answer = map[string]any{"locked": body["locked"], "sessions_closed": 2, "leases_revoked": 3}
		default:
			answer = map[string]any{"ok": true, "grant_id": "grant_02"}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(answer)
		return true
	}
	return func() []seatRequest {
		mu.Lock()
		defer mu.Unlock()
		return append([]seatRequest(nil), seen...)
	}
}

func TestSeatListHumanAndJSON(t *testing.T) {
	f := newFakeForged(t)
	serveSeat(t, f)
	stdout, stderr, err := runCLIWithFake(t, f, nil, "admin", "seat", "list")
	if err != nil {
		t.Fatalf("seat list: %v\n%s", err, stderr)
	}
	for _, want := range []string{"Lockdown: no", "SEAT", "PRINCIPAL", "grant_01", "p256:ab", "input,view", "unattended", "active",
		"2026-12-09", "machine:dev", "dmn_01PEER", "daemon", "ask-authority", "revoked"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("list output lacks %q:\n%s", want, stdout)
		}
	}
	stdout, _, err = runCLIWithFake(t, f, nil, "admin", "seat", "list", "-o", "json")
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(stdout), &got); err != nil || len(got["grants"].([]any)) != 2 {
		t.Fatalf("-o json is not the daemon document: %v\n%s", err, stdout)
	}
}

func TestSeatGrantSendsTheValidatedPolicy(t *testing.T) {
	f := newFakeForged(t)
	requests := serveSeat(t, f)
	key := "p256:" + strings.Repeat("0f", 32)
	stdout, stderr, err := runCLIWithFake(t, f, nil, "admin", "seat", "grant", "--principal", key,
		"--caps", "full", "--presence", "unattended", "--seat-context", "org", "--ttl", "720h")
	if err != nil {
		t.Fatalf("grant: %v\n%s", err, stderr)
	}
	if !strings.Contains(stdout, "Granted "+key+" (device) seat host: caps=full presence=unattended context=org [grant_02]") {
		t.Errorf("grant output: %s", stdout)
	}
	got := requests()
	if len(got) != 1 || got[0].path != seatGrantPath || got[0].method != http.MethodPost {
		t.Fatalf("requests = %+v", got)
	}
	b := got[0].body
	caps := b["caps"].(map[string]any)
	if b["principal"] != key || b["kind"] != "device" || b["seat"] != "host" || b["presence"] != "unattended" ||
		b["context"] != "org" || b["caps_preset"] != "full" || b["ttl_s"] != float64(720*3600) ||
		caps["clipboard_write"] != true || caps["diagnostics_stress"] != false {
		t.Errorf("grant body = %v", b)
	}

	for _, args := range [][]string{
		{"--principal", "p256:short"},
		{"--principal", key, "--caps", "root"},
		{"--principal", key, "--presence", "always"},
		{"--principal", key, "--seat", "laptop"},
		{"--principal", key, "--seat", "machine:a/b/c"},
		{"--principal", "dmn_01", "--kind", "device"},
	} {
		_, _, err := runCLIWithFake(t, f, nil, append([]string{"admin", "seat", "grant"}, args...)...)
		if err == nil {
			t.Errorf("grant %v was accepted", args)
		}
	}
	if n := len(requests()); n != 1 {
		t.Errorf("invalid grants reached swd: %d requests", n)
	}
	// A daemon principal defaults to kind daemon.
	if _, _, err := runCLIWithFake(t, f, nil, "admin", "seat", "grant", "--principal", "dmn_01PEER", "--caps", "view"); err != nil {
		t.Fatal(err)
	}
	if last := requests()[1].body; last["kind"] != "daemon" || last["caps_preset"] != "view" {
		t.Errorf("daemon grant body = %v", last)
	}
	// Every seat form swd accepts.
	for i, seat := range []string{"*", "machine:dev", "machine:docker/dev"} {
		if _, _, err := runCLIWithFake(t, f, nil, "admin", "seat", "grant", "--principal", key, "--seat", seat); err != nil {
			t.Fatalf("--seat %s: %v", seat, err)
		}
		if got := requests()[2+i].body["seat"]; got != seat {
			t.Errorf("--seat %s sent %v", seat, got)
		}
	}
}

func TestSeatRevokeNamesGrantOrPrincipal(t *testing.T) {
	f := newFakeForged(t)
	requests := serveSeat(t, f)
	for _, target := range []string{"grant_01", "p256:" + strings.Repeat("ab", 32)} {
		if _, stderr, err := runCLIWithFake(t, f, nil, "admin", "seat", "revoke", target); err != nil {
			t.Fatalf("revoke %s: %v\n%s", target, err, stderr)
		}
	}
	got := requests()
	if got[0].body["grant_id"] != "grant_01" || got[1].body["principal"] == nil || got[1].body["grant_id"] != nil {
		t.Errorf("revoke bodies = %v / %v", got[0].body, got[1].body)
	}
}

func TestSeatPairPrintsURIDetailsAndQR(t *testing.T) {
	f := newFakeForged(t)
	requests := serveSeat(t, f)
	stdout, stderr, err := runCLIWithFake(t, f, nil, "admin", "seat", "pair", "--presence", "unattended")
	if err != nil {
		t.Fatalf("pair: %v\n%s", err, stderr)
	}
	for _, want := range []string{
		seatTestPairURI, "single use, expires 2100-01-01 00:00:00 UTC",
		"Daemon:   dmn_01HOST", "presence=unattended", "Direct:   100.64.1.10:7443, 192.168.1.42:7443",
		"TLS pin:  sha256 1bec18cf…dff249d9", "Relays:   https://relay-eu.example.org", "▀", "It works once.",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("pair output lacks %q:\n%s", want, stdout)
		}
	}
	if body := requests()[0].body; body["ttl_s"] != float64(600) || body["seat"] != "host" {
		t.Errorf("pair body = %v", body)
	}
	stdout, _, err = runCLIWithFake(t, f, nil, "admin", "seat", "pair", "--no-qr", "-o", "json")
	if err != nil || strings.Contains(stdout, "▀") {
		t.Fatalf("pair -o json: %v\n%s", err, stdout)
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(stdout), &got); err != nil || got["pair_uri"] != seatTestPairURI {
		t.Errorf("pair -o json = %s", stdout)
	}
}

func TestSeatLockdown(t *testing.T) {
	f := newFakeForged(t)
	requests := serveSeat(t, f)
	stdout, _, err := runCLIWithFake(t, f, nil, "admin", "seat", "lockdown")
	if err != nil || !strings.Contains(stdout, "2 sessions closed, 3 unattended leases revoked") {
		t.Fatalf("lockdown: %v\n%s", err, stdout)
	}
	if _, _, err := runCLIWithFake(t, f, nil, "admin", "seat", "lockdown", "--clear"); err != nil {
		t.Fatal(err)
	}
	got := requests()
	if len(got) != 2 {
		t.Fatalf("requests = %+v", got)
	}
	if got[0].body["locked"] != true || got[1].body["locked"] != false {
		t.Errorf("lockdown bodies = %v / %v", got[0].body, got[1].body)
	}
}

func TestSeatArmUnattendedFindsTheAgent(t *testing.T) {
	origLook, origStat := seatAgentLookPath, seatAgentStat
	t.Cleanup(func() { seatAgentLookPath, seatAgentStat = origLook, origStat })
	seatAgentLookPath = func(string) (string, error) { return "", errors.New("not on PATH") }
	seatAgentStat = func(string) (os.FileInfo, error) { return nil, fs.ErrNotExist }
	f := newFakeForged(t)
	fake := &runner.Fake{}
	if _, _, err := runCLIWithFake(t, f, fake, "admin", "seat", "arm-unattended"); err == nil ||
		!strings.Contains(err.Error(), "plugged-in-agent is not on PATH") {
		t.Fatalf("missing agent: err = %v", err)
	}
	seatAgentLookPath = func(string) (string, error) { return "/opt/bin/plugged-in-agent", nil }
	stdout, _, err := runCLIWithFake(t, f, fake, "admin", "seat", "arm-unattended", "-o", "json")
	if err != nil {
		t.Fatal(err)
	}
	calls, _ := fake.Snapshot()
	if len(calls) != 1 || calls[0].Name != "/opt/bin/plugged-in-agent" || strings.Join(calls[0].Args, " ") != "--arm-unattended" {
		t.Fatalf("calls = %+v", calls)
	}
	if !strings.Contains(stdout, `"armed": true`) {
		t.Errorf("arm -o json = %s", stdout)
	}
}

func TestParseSeatPairURI(t *testing.T) {
	uri, err := parseSeatPairURI(seatTestPairURI)
	if err != nil {
		t.Fatal(err)
	}
	if uri.Daemon != "dmn_01HOST" || uri.Token != "tok_abc" || len(uri.Addrs) != 2 || len(uri.Relays) != 1 || len(uri.TLSPin) != 64 {
		t.Errorf("parsed = %+v", uri)
	}
	// A token escaped as sw-client-core's formatter escapes it.
	uri, err = parseSeatPairURI("sw://pair?daemon=d1&token=pair_tok%26%3D1")
	if err != nil || uri.Token != "pair_tok&=1" {
		t.Errorf("escaped token = %q, %v", uri.Token, err)
	}
	for _, bad := range []string{"sw://pair?daemon=d1", "sw://other?daemon=d1&token=t", "nonsense"} {
		if _, err := parseSeatPairURI(bad); err == nil {
			t.Errorf("%q parsed", bad)
		}
	}
}
