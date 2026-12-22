//go:build darwin || linux

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// These tests drive a real OpenVPN server and a real client tunnel through sw-netd's control API.
// Every other OpenVPN test uses a scripted stand-in, which cannot notice that a flag the real
// program needs is wrong for one operating system. They need root (OpenVPN creates a network
// interface) and an openvpn binary, so they run only when SW_LIVE_OPENVPN=1.

const liveProfile = "live"

// pollUntil checks done every 20ms until it holds or limit passes, and reports whether it held.
func pollUntil(t *testing.T, limit time.Duration, done func() bool) bool {
	t.Helper()
	deadline := time.NewTimer(limit)
	defer deadline.Stop()
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for !done() {
		select {
		case <-deadline.C:
			return false
		case <-tick.C:
		}
	}
	return true
}

func requireLiveOpenVPN(t *testing.T) string {
	t.Helper()
	if os.Getenv("SW_LIVE_OPENVPN") != "1" {
		t.Skip("set SW_LIVE_OPENVPN=1 and run as root to drive a real OpenVPN tunnel")
	}
	if os.Geteuid() != 0 {
		t.Fatal("SW_LIVE_OPENVPN=1 needs root")
	}
	for _, path := range []string{"/usr/sbin/openvpn", "/opt/homebrew/sbin/openvpn", "/usr/local/sbin/openvpn"} {
		if isRegularExecutableFollowing(path) {
			return path
		}
	}
	t.Fatal("no openvpn binary found")
	return ""
}

func isRegularExecutableFollowing(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.Mode().IsRegular() && fi.Mode()&0o111 != 0
}

type livePKI struct{ ca, cert, key string }

func newLivePKI(t *testing.T) livePKI {
	t.Helper()
	issue := func(tmpl, parent *x509.Certificate, signer *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if parent == nil {
			parent, signer = tmpl, key
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, signer)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return cert, key
	}
	base := func(serial int64, name string) *x509.Certificate {
		return &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true,
		}
	}
	caTmpl := base(1, "live test CA")
	caTmpl.IsCA, caTmpl.KeyUsage = true, x509.KeyUsageCertSign|x509.KeyUsageCRLSign
	ca, caKey := issue(caTmpl, nil, nil)
	srvTmpl := base(2, "vpn.live.test")
	srvTmpl.KeyUsage, srvTmpl.ExtKeyUsage = x509.KeyUsageDigitalSignature, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	srv, srvKey := issue(srvTmpl, ca, caKey)
	keyDER, err := x509.MarshalPKCS8PrivateKey(srvKey)
	if err != nil {
		t.Fatal(err)
	}
	block := func(kind string, der []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}))
	}
	return livePKI{block("CERTIFICATE", ca.Raw), block("CERTIFICATE", srv.Raw), block("PRIVATE KEY", keyDER)}
}

func freeUDPPort(t *testing.T) int {
	t.Helper()
	c, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	return c.LocalAddr().(*net.UDPAddr).Port
}

// startLiveServer runs a real OpenVPN server that accepts password "secret" + code "123456".
func startLiveServer(t *testing.T, binary string, pki livePKI) (port int, stop func()) {
	t.Helper()
	dir := t.TempDir()
	write := func(name, body string, mode os.FileMode) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	verify := write("verify.sh", "#!/bin/sh\n[ \"$(sed -n 2p \"$1\")\" = secret123456 ]\n", 0o700)
	port = freeUDPPort(t)
	logPath := filepath.Join(dir, "server.log")
	logFile, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(binary,
		"--dev", "tun", "--proto", "udp4", "--local", "127.0.0.1", "--port", fmt.Sprint(port),
		"--server", "10.213.77.0", "255.255.255.0", "--topology", "subnet",
		"--ca", write("ca.pem", pki.ca, 0o600), "--cert", write("cert.pem", pki.cert, 0o600), "--key", write("key.pem", pki.key, 0o600),
		"--dh", "none", "--verify-client-cert", "none", "--username-as-common-name",
		"--script-security", "2", "--auth-user-pass-verify", verify, "via-file", "--tmp-dir", dir,
		"--push", "dhcp-option DNS 10.213.77.1", "--push", "dhcp-option DOMAIN live.test",
		"--keepalive", "2", "8", "--verb", "3")
	cmd.Stdout, cmd.Stderr = logFile, logFile
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	stopped := false
	stop = func() {
		if !stopped {
			stopped = true
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}
	t.Cleanup(func() {
		stop()
		if t.Failed() {
			out, _ := os.ReadFile(logPath)
			t.Logf("openvpn server log tail:\n%s", out[max(0, len(out)-1500):])
		}
	})
	if !pollUntil(t, 15*time.Second, func() bool {
		out, _ := os.ReadFile(logPath)
		return bytes.Contains(out, []byte("Initialization Sequence Completed"))
	}) {
		t.Fatal("the OpenVPN server did not start")
	}
	return port, stop
}

type liveNetd struct {
	t      *testing.T
	client *http.Client
}

func startLiveNetd(t *testing.T) *liveNetd {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "swlive")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	sock := filepath.Join(dir, "c.sock")
	var log bytes.Buffer
	exited := make(chan error, 1)
	go func() {
		exited <- startDaemon(ctx, serveConfig{
			ownerUID: 0, socketPath: sock, stateDir: filepath.Join(dir, "s"), runDir: filepath.Join(dir, "r"),
			tsStateDir: filepath.Join(dir, "ts"), noAutostart: true,
		}, io.Discard, &log)
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-exited; err != nil {
			t.Errorf("sw-netd exited with: %v", err)
		}
		if t.Failed() {
			t.Logf("sw-netd log:\n%s", log.String())
		}
		_ = os.RemoveAll(dir)
	})
	n := &liveNetd{t: t, client: &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sock)
		},
	}}}
	if !pollUntil(t, 5*time.Second, func() bool {
		resp, err := n.client.Get("http://x/v1/hello")
		if err == nil {
			_ = resp.Body.Close()
		}
		return err == nil
	}) {
		t.Fatal("sw-netd did not start")
	}
	return n
}

func (n *liveNetd) do(method, path string, body, out any) int {
	n.t.Helper()
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			n.t.Fatal(err)
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(n.t.Context(), method, "http://x"+path, reader)
	if err != nil {
		n.t.Fatal(err)
	}
	resp, err := n.client.Do(req)
	if err != nil {
		n.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			n.t.Fatalf("%s %s: %v: %s", method, path, err, raw)
		}
	}
	return resp.StatusCode
}

type liveStatus struct {
	Profiles []struct {
		State     string `json:"state"`
		Phase     string `json:"phase"`
		AttemptID string `json:"attempt_id"`
		Error     *struct {
			Code       string `json:"code"`
			Message    string `json:"message"`
			NextAction string `json:"next_action"`
		} `json:"error"`
	} `json:"profiles"`
	Challenges []struct {
		ID        string `json:"id"`
		AttemptID string `json:"attempt_id"`
	} `json:"challenges"`
}

// connect starts an attempt, answers its code prompt with code, and follows it until it settles.
func (n *liveNetd) connect(code string) (final liveStatus, lastPhase string) {
	n.t.Helper()
	n.do(http.MethodPost, "/v1/profiles/"+liveProfile+"/connect",
		map[string]any{"secrets": map[string]string{"username": "alice", "password": "secret"}}, nil)
	answered := false
	if !pollUntil(n.t, 40*time.Second, func() bool {
		final = liveStatus{}
		n.do(http.MethodGet, "/v1/status", nil, &final)
		p := final.Profiles[0]
		if p.Phase != "" {
			lastPhase = p.Phase
		}
		if p.State == "needs_auth" && !answered && len(final.Challenges) > 0 {
			answered = true
			ch := final.Challenges[0]
			n.do(http.MethodPost, "/v1/challenges/"+ch.ID+"/supply",
				map[string]any{"attempt_id": ch.AttemptID, "secrets": map[string]string{"otp": code}}, nil)
		}
		return p.State == "connected" || p.State == "failed"
	}) {
		n.t.Fatalf("the attempt never settled; last step %q; log %s", lastPhase, n.log())
	}
	return final, lastPhase
}

func (n *liveNetd) saveProfile(ca, remote string) {
	n.t.Helper()
	cfg := "client\ndev tun\nnobind\nremote " + remote + "\nremote-cert-tls server\nauth-user-pass\n<ca>\n" + ca + "</ca>\n"
	status := n.do(http.MethodPut, "/v1/profiles/"+liveProfile, map[string]any{
		"id": liveProfile, "driver": "openvpn", "domains": []string{"live.test"},
		"config": map[string]any{"ovpn": cfg, "routing_mode": "split_gateway", "mfa_mode": "otp_prompt"},
	}, nil)
	if status/100 != 2 {
		n.t.Fatalf("save profile: HTTP %d", status)
	}
}

func (n *liveNetd) expectFailure(ca, remote, code, want string) {
	n.t.Helper()
	n.saveProfile(ca, remote)
	st, _ := n.connect(code)
	if p := st.Profiles[0]; p.State != "failed" || p.Error == nil || p.Error.Code != want || p.Error.NextAction == "" {
		n.t.Errorf("got state %s error %+v, want %s; log %s", p.State, p.Error, want, n.log())
	}
}

func (n *liveNetd) expectConnected(ca, remote string) {
	n.t.Helper()
	n.saveProfile(ca, remote)
	st, _ := n.connect("123456")
	p := st.Profiles[0]
	if p.State != "connected" || p.Error != nil {
		n.t.Fatalf("state %s error %+v log %s", p.State, p.Error, n.log())
	}
	// A loopback handshake can finish between two polls, so read the steps from the event stream.
	seen := n.phasesOf(p.AttemptID)
	for _, want := range []string{"contacting", "authenticating", "setting_up"} {
		if !slices.Contains(seen, want) {
			n.t.Errorf("step %q was never reported; saw %v", want, seen)
		}
	}
}

func (n *liveNetd) phasesOf(attemptID string) []string {
	n.t.Helper()
	ctx, cancel := context.WithTimeout(n.t.Context(), 300*time.Millisecond)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://x/v1/events", nil)
	if err != nil {
		n.t.Fatal(err)
	}
	resp, err := n.client.Do(req)
	if err != nil {
		n.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var phases []string
	for dec := json.NewDecoder(resp.Body); ; {
		var ev struct {
			AttemptID string `json:"attempt_id"`
			Phase     string `json:"phase"`
		}
		if dec.Decode(&ev) != nil {
			return phases // the read deadline ends an otherwise endless stream
		}
		if ev.AttemptID == attemptID && ev.Phase != "" {
			phases = append(phases, ev.Phase)
		}
	}
}

func (n *liveNetd) log() string {
	n.t.Helper()
	var log struct {
		Lines []struct {
			Text string `json:"text"`
		} `json:"lines"`
	}
	n.do(http.MethodGet, "/v1/profiles/"+liveProfile+"/log", nil, &log)
	var out strings.Builder
	for _, l := range log.Lines {
		out.WriteString("\n  " + l.Text)
	}
	return out.String()
}

func (n *liveNetd) disconnect() {
	n.t.Helper()
	n.do(http.MethodPost, "/v1/profiles/"+liveProfile+"/disconnect", map[string]any{}, nil)
}

func TestLiveOpenVPNConnects(t *testing.T) {
	binary := requireLiveOpenVPN(t)
	pki := newLivePKI(t)
	port, stopServer := startLiveServer(t, binary, pki)
	netd := startLiveNetd(t)
	server := fmt.Sprintf("127.0.0.1 %d udp", port)

	netd.expectConnected(pki.ca, server)
	netd.disconnect()
	netd.expectFailure(pki.ca, server, "000000", "SW_NET_AUTH_FAILED")
	netd.expectConnected(pki.ca, server)

	if log := netd.log(); log == "" || strings.Contains(log, "secret") {
		t.Errorf("the connection log is empty or carries the password: %q", log)
	}

	stopServer()
	if !pollUntil(t, 20*time.Second, func() bool {
		var st liveStatus
		netd.do(http.MethodGet, "/v1/status", nil, &st)
		return st.Profiles[0].State != "connected"
	}) {
		t.Fatal("the server went away but the profile still says connected")
	}
}

func TestLiveOpenVPNExplainsFailures(t *testing.T) {
	binary := requireLiveOpenVPN(t)
	t.Parallel()
	pki := newLivePKI(t)
	t.Run("untrusted server", func(t *testing.T) {
		t.Parallel()
		port, _ := startLiveServer(t, binary, pki)
		startLiveNetd(t).expectFailure(newLivePKI(t).ca, fmt.Sprintf("127.0.0.1 %d udp", port), "123456", "SW_NET_CERTIFICATE_INVALID")
	})
	t.Run("nobody listening", func(t *testing.T) {
		t.Parallel()
		startLiveNetd(t).expectFailure(pki.ca, fmt.Sprintf("127.0.0.1 %d udp", freeUDPPort(t)), "123456", "SW_NET_SERVER_UNREACHABLE")
	})
	t.Run("unknown server name", func(t *testing.T) {
		t.Parallel()
		startLiveNetd(t).expectFailure(pki.ca, "does-not-exist.invalid 1194 udp", "123456", "SW_NET_ENDPOINT_UNRESOLVED")
	})
}
