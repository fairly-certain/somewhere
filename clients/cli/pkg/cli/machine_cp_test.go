package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
)

func TestParseRemotePath(t *testing.T) {
	cases := []struct {
		spec       string
		wantMach   string
		wantPath   string
		wantRemote bool
	}{
		{"./local.txt", "", "./local.txt", false},
		{"../local.txt", "", "../local.txt", false},
		{"/tmp/local.txt", "", "/tmp/local.txt", false},
		{"~/local.txt", "", "~/local.txt", false},
		{"plain.txt", "", "plain.txt", false},
		{"boat/m1:/tmp/a.txt", "boat/m1", "/tmp/a.txt", true},
		{"boat-android/trial:app.apk", "boat-android/trial", "app.apk", true},
		{"int-9054:/home/dev/out.log", "int-9054", "/home/dev/out.log", true},
	}
	for _, tc := range cases {
		m, p, ok := parseRemotePath(tc.spec)
		if m != tc.wantMach || p != tc.wantPath || ok != tc.wantRemote {
			t.Errorf("parseRemotePath(%q) = (%q, %q, %v), want (%q, %q, %v)",
				tc.spec, m, p, ok, tc.wantMach, tc.wantPath, tc.wantRemote)
		}
	}
}

func TestMachineCPUploadAndDownload(t *testing.T) {
	f := startExecFakeDaemon(t)
	tmp := t.TempDir()

	// 1. Small upload (inline path).
	smallSrc := filepath.Join(tmp, "hello.txt")
	smallBody := []byte("hello from forge cp\n")
	if err := os.WriteFile(smallSrc, smallBody, 0o644); err != nil {
		t.Fatal(err)
	}
	var uploadedStdin string
	f.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
		if s, ok := args["stdin"].(string); ok {
			uploadedStdin = s
		}
		return 0, "", "", nil
	}
	out, _, err := f.run("", "machine", "cp", smallSrc, "9054:/tmp/hello.txt", "-o", "json")
	if err != nil {
		t.Fatalf("small upload failed: %v", err)
	}
	if decoded, decErr := base64.StdEncoding.DecodeString(uploadedStdin); decErr != nil || !bytes.Equal(decoded, smallBody) {
		t.Fatalf("uploaded stdin=%q decoded=%q err=%v", uploadedStdin, decoded, decErr)
	}
	if !strings.Contains(out, `"direction": "upload"`) {
		t.Fatalf("unexpected upload json: %s", out)
	}

	// 2. Download with SHA-256 verification.
	dlBody := []byte("downloaded apk payload bytes")
	dlSum := sha256.Sum256(dlBody)
	dlHex := hex.EncodeToString(dlSum[:])
	f.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
		return 0, dlHex + "\n" + base64.StdEncoding.EncodeToString(dlBody) + "\n", "", nil
	}
	dlDst := filepath.Join(tmp, "out.bin")
	out, _, err = f.run("", "machine", "cp", "9054:/tmp/out.bin", dlDst)
	if err != nil {
		t.Fatalf("download failed: %v", err)
	}
	gotBytes, err := os.ReadFile(dlDst)
	if err != nil || !bytes.Equal(gotBytes, dlBody) {
		t.Fatalf("downloaded file=%q err=%v", gotBytes, err)
	}
	if !strings.Contains(out, "downloaded") || !strings.Contains(out, dlHex[:12]) {
		t.Fatalf("unexpected download summary: %q", out)
	}

	// 3. Reject local->local and empty remote paths.
	if _, _, err := f.run("", "machine", "cp", smallSrc, dlDst); err == nil || !strings.Contains(err.Error(), "SW_CP_TARGET_INVALID") {
		t.Fatalf("expected invalid target error for local->local, got %v", err)
	}
	if _, _, err := f.run("", "machine", "cp", "9054:", "9054:/b"); err == nil || !strings.Contains(err.Error(), "SW_CP_TARGET_INVALID") {
		t.Fatalf("expected invalid target error for empty remote path, got %v", err)
	}

	// 4. Phase 5: machine-to-machine copy streams verified bytes via private disk staging!
	m2mPayload := []byte("cross-machine-verified-payload")
	m2mSum := sha256.Sum256(m2mPayload)
	m2mHex := hex.EncodeToString(m2mSum[:])
	var pushedStdin string
	f.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
		if s, ok := args["stdin"].(string); ok && s != "" {
			pushedStdin = s
			return 0, "", "", nil
		}
		return 0, m2mHex + "\n" + base64.StdEncoding.EncodeToString(m2mPayload) + "\n", "", nil
	}
	out, _, err = f.run("", "machine", "cp", "9054:/a", "9054:/b", "-o", "json")
	if err != nil {
		t.Fatalf("machine-to-machine copy failed: %v", err)
	}
	if !strings.Contains(out, `"direction": "machine_to_machine"`) || !strings.Contains(out, m2mHex) {
		t.Fatalf("unexpected machine_to_machine output: %s", out)
	}
	if decoded, decErr := base64.StdEncoding.DecodeString(pushedStdin); decErr != nil || !bytes.Equal(decoded, m2mPayload) {
		t.Fatalf("machine-to-machine pushed bytes mismatch: decoded=%q err=%v", decoded, decErr)
	}

	// 5. Phase 5: --no-network policy enforcement (local allowed, cloud/peer refused with 0 exec calls)
	localRow := viewMachine{Host: "linux-box", Machine: "local/vm-1", ProviderInstance: "local"}
	localRow.Fleet.Provider = "firecracker"
	if err := enforceMachineCPNetworkScope(transferScopeLocalOnly, "linux-box", localRow); err != nil {
		t.Fatalf("expected local firecracker machine allowed under --no-network, got %v", err)
	}
	boatRow := viewMachine{Host: "linux-box", Machine: "boat/build-1", ProviderInstance: "boat"}
	boatRow.Fleet.Provider = "boat"
	if err := enforceMachineCPNetworkScope(transferScopeLocalOnly, "linux-box", boatRow); err == nil || !strings.Contains(err.Error(), "SW_TRANSFER_NETWORK_FORBIDDEN") {
		t.Fatalf("expected SW_TRANSFER_NETWORK_FORBIDDEN for boat under --no-network, got %v", err)
	}
	macPeerRow := viewMachine{Host: "macbook-pro", Machine: "apple/mac-1", ProviderInstance: "local"}
	macPeerRow.Fleet.Provider = "apple"
	if err := enforceMachineCPNetworkScope(transferScopeLocalOnly, "linux-box", macPeerRow); err == nil || !strings.Contains(err.Error(), "SW_TRANSFER_NETWORK_FORBIDDEN") {
		t.Fatalf("expected SW_TRANSFER_NETWORK_FORBIDDEN for cross-host peer under --no-network, got %v", err)
	}
	if err := enforceMachineCPNetworkScope(transferScopeExistingControlOnly, "linux-box", macPeerRow); err == nil || !strings.Contains(err.Error(), "SW_TRANSFER_NETWORK_FORBIDDEN") {
		t.Fatalf("expected SW_TRANSFER_NETWORK_FORBIDDEN for cross-host peer under existing_control_only, got %v", err)
	}
	if err := enforceMachineCPNetworkScope(transferScopeApprovedNetwork, "linux-box", boatRow, macPeerRow); err != nil {
		t.Fatalf("expected boat->linux->mac allowed under approved_network, got %v", err)
	}
	if _, err := resolveMachineCPNetworkScope("approved_network", true); err == nil || !strings.Contains(err.Error(), "SW_TRANSFER_NETWORK_FORBIDDEN") {
		t.Fatalf("expected --no-network + --network-scope=approved_network to fail closed, got %v", err)
	}
}

func TestMachineCPTimeoutSeconds(t *testing.T) {
	tmp := t.TempDir()
	smallSrc := filepath.Join(tmp, "small.txt")
	if err := os.WriteFile(smallSrc, []byte("small"), 0o644); err != nil {
		t.Fatal(err)
	}
	largeSrc := filepath.Join(tmp, "large.bin")
	largeBody := bytes.Repeat([]byte("A"), 2048)
	if err := os.WriteFile(largeSrc, largeBody, 0o644); err != nil {
		t.Fatal(err)
	}
	dlBody := []byte("remote-payload")
	dlSum := sha256.Sum256(dlBody)
	dlHex := hex.EncodeToString(dlSum[:])

	gotTimeout := func(t *testing.T, f *execFakeDaemon, idx int) float64 {
		t.Helper()
		f.mu.Lock()
		defer f.mu.Unlock()
		if idx >= len(f.sent) {
			t.Fatalf("expected at least %d sent intents, got %d", idx+1, len(f.sent))
		}
		raw, ok := f.sent[idx].Arguments["timeout_seconds"]
		if !ok {
			t.Fatalf("intent %d missing timeout_seconds in %#v", idx, f.sent[idx].Arguments)
		}
		val, ok := raw.(float64)
		if !ok {
			t.Fatalf("intent %d timeout_seconds = %T (%v), want float64", idx, raw, raw)
		}
		return val
	}

	// Default timeout (300s) across inline upload, streamed upload, and download.
	f := startExecFakeDaemon(t)
	f.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
		argv, _ := args["argv"].([]any)
		if len(argv) >= 3 {
			if cmdStr, _ := argv[2].(string); strings.Contains(cmdStr, "base64 < \"$target\"") {
				return 0, dlHex + "\n" + base64.StdEncoding.EncodeToString(dlBody) + "\n", "", nil
			}
		}
		return 0, "", "", nil
	}
	if _, _, err := f.run("", "machine", "cp", smallSrc, "9054:/tmp/small.txt"); err != nil {
		t.Fatalf("inline upload failed: %v", err)
	}
	if got := gotTimeout(t, f, 0); got != defaultMachineCPTimeoutSeconds {
		t.Fatalf("inline upload timeout_seconds = %v, want %d", got, defaultMachineCPTimeoutSeconds)
	}

	if _, _, err := f.run("", "machine", "cp", largeSrc, "9054:/tmp/large.bin"); err != nil {
		t.Fatalf("streamed upload failed: %v", err)
	}
	if got := gotTimeout(t, f, 1); got != defaultMachineCPTimeoutSeconds {
		t.Fatalf("streamed upload timeout_seconds = %v, want %d", got, defaultMachineCPTimeoutSeconds)
	}
	if streamFlag, _ := f.sent[1].Arguments["stream"].(bool); !streamFlag {
		t.Fatalf("expected stream=true on large upload, got %#v", f.sent[1].Arguments)
	}

	dlDst := filepath.Join(tmp, "dl.bin")
	if _, _, err := f.run("", "machine", "cp", "9054:/tmp/dl.bin", dlDst); err != nil {
		t.Fatalf("download failed: %v", err)
	}
	if got := gotTimeout(t, f, 2); got != defaultMachineCPTimeoutSeconds {
		t.Fatalf("download timeout_seconds = %v, want %d", got, defaultMachineCPTimeoutSeconds)
	}

	// Explicit --timeout overrides default across streamed upload and download.
	f2 := startExecFakeDaemon(t)
	f2.execHandler = f.execHandler
	if _, _, err := f2.run("", "machine", "cp", "--timeout", "600", largeSrc, "9054:/tmp/large.bin"); err != nil {
		t.Fatalf("streamed upload with --timeout failed: %v", err)
	}
	if got := gotTimeout(t, f2, 0); got != 600 {
		t.Fatalf("explicit streamed upload timeout_seconds = %v, want 600", got)
	}
	if _, _, err := f2.run("", "machine", "cp", "--timeout", "420", "9054:/tmp/dl.bin", dlDst); err != nil {
		t.Fatalf("download with --timeout failed: %v", err)
	}
	if got := gotTimeout(t, f2, 1); got != 420 {
		t.Fatalf("explicit download timeout_seconds = %v, want 420", got)
	}

	// Invalid --timeout values are rejected before hitting the daemon.
	if _, _, err := f2.run("", "machine", "cp", "--timeout", "0", smallSrc, "9054:/tmp/small.txt"); err == nil || !strings.Contains(err.Error(), "SW_CP_TIMEOUT_INVALID") {
		t.Fatalf("expected SW_CP_TIMEOUT_INVALID for --timeout 0, got %v", err)
	}
	if _, _, err := f2.run("", "machine", "cp", "--timeout", "90000", smallSrc, "9054:/tmp/small.txt"); err == nil || !strings.Contains(err.Error(), "SW_CP_TIMEOUT_INVALID") {
		t.Fatalf("expected SW_CP_TIMEOUT_INVALID for --timeout 90000, got %v", err)
	}
}

func TestRemoteHTTPSForwardCookieProxyAndInspectInstance(t *testing.T) {
	// Mock Boat edge preview endpoint that requires cookie exchanged from ?_token=.
	edgeServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("_token") == "edge_secret_tok" {
			http.SetCookie(w, &http.Cookie{Name: "boat_sess", Value: "authenticated_cookie_val", Path: "/"})
			http.Redirect(w, r, "/", http.StatusFound)
			return
		}
		if !strings.Contains(r.Header.Get("Cookie"), "boat_sess=authenticated_cookie_val") {
			http.Error(w, "missing auth cookie", http.StatusUnauthorized)
			return
		}
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "HELLO_FROM_REMOTE_GUEST")
	}))
	t.Cleanup(edgeServer.Close)

	boatAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/sandboxes/bx_fwd1/host" {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{
			"url": edgeServer.URL + "/?_token=edge_secret_tok",
		})
	}))
	t.Cleanup(boatAPI.Close)

	origBase := boatPreviewAPIBase
	boatPreviewAPIBase = boatAPI.URL
	t.Cleanup(func() { boatPreviewAPIBase = origBase })
	t.Setenv("BOAT_API_KEY", "test-boat-key")

	// Verify cookie exchange + reverse proxy handler directly (fast, deterministic).
	cookie, err := exchangeRemotePreviewCookie(t.Context(), edgeServer.URL+"/?_token=edge_secret_tok")
	if err != nil {
		t.Fatalf("exchangeRemotePreviewCookie: %v", err)
	}
	if cookie != "boat_sess=authenticated_cookie_val" {
		t.Fatalf("cookie = %q", cookie)
	}
	upstream, err := url.Parse(edgeServer.URL)
	if err != nil {
		t.Fatal(err)
	}
	var proxyErr bytes.Buffer
	localProxy := httptest.NewServer(newRemoteHTTPSProxyHandler(upstream, cookie, nil, "boat-android/signin-trial", 30000, &proxyErr))
	t.Cleanup(localProxy.Close)

	resp, err := http.Get(localProxy.URL + "/")
	if err != nil {
		t.Fatalf("GET through local proxy: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(body) != "HELLO_FROM_REMOTE_GUEST" {
		t.Fatalf("status=%d body=%q", resp.StatusCode, body)
	}
	if resp.Header.Get("X-Frame-Options") != "" {
		t.Fatalf("expected X-Frame-Options stripped, got %q", resp.Header.Get("X-Frame-Options"))
	}

	// Verify 502 from remote edge logs actionable 0.0.0.0 bind guidance.
	badGw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "upstream unavailable", http.StatusBadGateway)
	}))
	t.Cleanup(badGw.Close)
	badUpstream, _ := url.Parse(badGw.URL)
	var badErr bytes.Buffer
	badProxy := httptest.NewServer(newRemoteHTTPSProxyHandler(badUpstream, "", nil, "boat/demo", 30000, &badErr))
	t.Cleanup(badProxy.Close)
	badResp, err := http.Get(badProxy.URL + "/")
	if err != nil {
		t.Fatalf("GET bad proxy: %v", err)
	}
	_ = badResp.Body.Close()
	if !strings.Contains(badErr.String(), "0.0.0.0:30000") {
		t.Fatalf("expected 0.0.0.0:30000 hint on 502, got %q", badErr.String())
	}

	// Verify guest wait script includes loopback-only warning check for remote providers.
	waitScript := buildGuestWaitScript([]string{"http://127.0.0.1:30000/"}, 10, 1, 30000, true)
	if !strings.Contains(waitScript, "LOOPBACK_ONLY=1") {
		t.Fatalf("expected LOOPBACK_ONLY check in remote wait script, got:\n%s", waitScript)
	}

	// Verify `forge machine inspect` surfaces instance and guest user for Boat.
	dir, err := os.MkdirTemp("/tmp", "finsp-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "d.sock")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/views/machines" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"rows": []map[string]any{{
					"key":    "boat-android/signin-trial",
					"source": "boat-android",
					"current": map[string]any{
						"host":              "maybe",
						"machine":           "boat/signin-trial",
						"provider_instance": "boat-android",
						"external_id":       "bx_fwd1",
						"observed":          "running",
						"platform":          "linux-amd64",
						"address":           edgeServer.URL,
						"fleet": map[string]any{
							"name":     "signin-trial",
							"provider": "boat",
							"address":  edgeServer.URL,
						},
					},
				}},
				"coverage": []map[string]any{{"source": "boat-android", "status": "checked", "freshness": "current"}},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"rows": []any{}, "coverage": []any{}})
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	var out, errOut bytes.Buffer
	root := NewRootCommand(Dependencies{Out: &out, ErrOut: &errOut, DaemonSocket: socket})
	root.SetArgs([]string{"machine", "inspect", "boat-android/signin-trial"})
	if err := root.Execute(); err != nil {
		t.Fatalf("machine inspect failed: %v", err)
	}
	text := out.String()
	if !strings.Contains(text, "instance: boat-android\n") || !strings.Contains(text, "user: user\n") {
		t.Fatalf("expected instance and user in inspect output, got:\n%s", text)
	}
}

func TestDefaultScriptInterpreterHonorsShebang(t *testing.T) {
	cases := []struct {
		name string
		path string
		body string
		want []string
	}{
		{"env bash in .sh", "setup.sh", "#!/usr/bin/env bash\nset -euo pipefail\n", []string{"bash", "-s"}},
		{"bin bash in .sh", "setup.sh", "#!/bin/bash\n", []string{"bash", "-s"}},
		{"env python3 in extensionless", "run", "#!/usr/bin/env python3\nprint(1)\n", []string{"python3", "-"}},
		{"env node in extensionless", "run", "#!/usr/bin/env node\n", []string{"node", "-"}},
		{"fallback ext .py", "tool.py", "print(1)\n", []string{"python3", "-"}},
		{"fallback ext .sh", "plain.sh", "echo ok\n", []string{"sh", "-s"}},
	}
	for _, tc := range cases {
		got := defaultScriptInterpreter(tc.path, []byte(tc.body))
		if strings.Join(got, " ") != strings.Join(tc.want, " ") {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestCopyDaemonCompanionsInstallsSiblingBroker(t *testing.T) {
	src := t.TempDir()
	dst := t.TempDir()
	brokerSrc := filepath.Join(src, "sw-broker")
	if err := os.WriteFile(brokerSrc, []byte("#!/bin/sh\necho broker\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := copyDaemonCompanions(src, dst); err != nil {
		t.Fatalf("copyDaemonCompanions: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(dst, "sw-broker"))
	if err != nil || !strings.Contains(string(got), "echo broker") {
		t.Fatalf("expected copied sw-broker, got %q err=%v", got, err)
	}
}

func TestMachineListAndFleetQualifyRemoteInstances(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "forge-mlf-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "d.sock")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/daemon":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"arguments": map[string]string{"daemon": "dmn_self"},
			})
		case "/v1/views/machines":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"rows": []map[string]any{
					{
						"key":    "local/vm-1",
						"source": "local",
						"owner":  "dmn_self",
						"current": map[string]any{
							"host":              "maybe",
							"machine":           "firecracker/vm-1",
							"provider_instance": "local",
							"observed":          "running",
							"platform":          "linux-amd64",
							"fleet":             map[string]any{"name": "vm-1", "provider": "firecracker", "state": "running"},
						},
					},
					{
						"key":    "boat-android/signin-trial",
						"source": "boat-android",
						"owner":  "dmn_self",
						"current": map[string]any{
							"host":              "maybe",
							"machine":           "boat/signin-trial",
							"provider_instance": "boat-android",
							"observed":          "stopped",
							"platform":          "linux-amd64",
							"fleet":             map[string]any{"name": "signin-trial", "provider": "boat", "state": "stopped"},
						},
					},
				},
				"coverage": []map[string]any{
					{"source": "local", "status": "checked", "freshness": "current"},
					{"source": "boat-android", "status": "checked", "freshness": "current"},
				},
			})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"rows": []any{}, "coverage": []any{}})
		}
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	var listOut, listErr bytes.Buffer
	listCmd := NewRootCommand(Dependencies{Out: &listOut, ErrOut: &listErr, DaemonSocket: socket})
	listCmd.SetArgs([]string{"machine", "list", "--no-color"})
	if err := listCmd.Execute(); err != nil {
		t.Fatalf("machine list failed: %v", err)
	}
	if !strings.Contains(listOut.String(), "boat-android/signin-trial") {
		t.Fatalf("expected qualified boat-android/signin-trial in machine list, got:\n%s", listOut.String())
	}

	var fleetOut, fleetErr bytes.Buffer
	fleetCmd := NewRootCommand(Dependencies{Out: &fleetOut, ErrOut: &fleetErr, DaemonSocket: socket})
	fleetCmd.SetArgs([]string{"fleet", "--no-color"})
	if err := fleetCmd.Execute(); err != nil {
		t.Fatalf("fleet failed: %v", err)
	}
	if !strings.Contains(fleetOut.String(), "[boat-android] (this host)") || !strings.Contains(fleetOut.String(), "boat-android/signin-trial") {
		t.Fatalf("expected [boat-android] section and qualified name in fleet output, got:\n%s", fleetOut.String())
	}
}
