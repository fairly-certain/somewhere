//go:build darwin || linux

package main

import (
	"bufio"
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
	"sync"
	"testing"
	"time"
)

// These tests drive a real OpenVPN server and a real client tunnel through sw-netd's control API.
// Every other OpenVPN test uses a scripted stand-in, which cannot notice that a flag the real
// program needs is wrong for one operating system. They need root (OpenVPN creates a network
// interface) and an openvpn binary, so they run only when SW_LIVE_OPENVPN=1.

const liveProfile = "live"

// waitForLine copies r into log and returns once a line contains want.
func waitForLine(t *testing.T, r io.Reader, log *syncBuffer, want string) {
	t.Helper()
	found := make(chan struct{})
	go func() {
		seen := false
		for sc := bufio.NewScanner(r); sc.Scan(); {
			_, _ = log.Write(append(sc.Bytes(), '\n'))
			if !seen && strings.Contains(sc.Text(), want) {
				seen = true
				close(found)
			}
		}
	}()
	select {
	case <-found:
	case <-time.After(15 * time.Second):
		t.Fatalf("never printed %q:\n%s", want, log)
	}
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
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
	cmd := exec.Command(binary,
		"--dev", "tun", "--proto", "udp4", "--local", "127.0.0.1", "--port", fmt.Sprint(port),
		"--server", "10.213.77.0", "255.255.255.0", "--topology", "subnet",
		"--ca", write("ca.pem", pki.ca, 0o600), "--cert", write("cert.pem", pki.cert, 0o600), "--key", write("key.pem", pki.key, 0o600),
		"--dh", "none", "--verify-client-cert", "none", "--username-as-common-name",
		"--script-security", "2", "--auth-user-pass-verify", verify, "via-file", "--tmp-dir", dir,
		"--push", "dhcp-option DNS 10.213.77.1", "--push", "dhcp-option DOMAIN live.test",
		"--keepalive", "2", "8", "--verb", "3")
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	var log syncBuffer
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
			text := log.String()
			t.Logf("openvpn server log tail:\n%s", text[max(0, len(text)-1500):])
		}
	})
	waitForLine(t, out, &log, "Initialization Sequence Completed")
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
	var log syncBuffer
	stdout, stdoutWriter := io.Pipe()
	exited := make(chan error, 1)
	go func() {
		err := startDaemon(ctx, serveConfig{
			ownerUID: 0, socketPath: sock, stateDir: filepath.Join(dir, "s"), runDir: filepath.Join(dir, "r"),
			tsStateDir: filepath.Join(dir, "ts"), noAutostart: true,
		}, stdoutWriter, &log)
		_ = stdoutWriter.Close()
		exited <- err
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
	waitForLine(t, stdout, &log, "listening on")
	return &liveNetd{t: t, client: &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sock)
		},
	}}}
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

type liveError struct {
	Code       string `json:"code"`
	Message    string `json:"message"`
	NextAction string `json:"next_action"`
}

type liveEvent struct {
	AttemptID string     `json:"attempt_id"`
	State     string     `json:"state"`
	Phase     string     `json:"phase"`
	Error     *liveError `json:"error"`
	Challenge *struct {
		ID string `json:"id"`
	} `json:"challenge"`
}

// follow reads attempt's events from its start until done accepts one, and returns that event.
func (n *liveNetd) follow(attempt string, limit time.Duration, done func(liveEvent) bool) liveEvent {
	n.t.Helper()
	ctx, cancel := context.WithTimeout(n.t.Context(), limit)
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
	for dec := json.NewDecoder(resp.Body); ; {
		var ev liveEvent
		if err := dec.Decode(&ev); err != nil {
			n.t.Fatalf("attempt %s never got there within %s: %v; log %s", attempt, limit, err, n.log())
		}
		if ev.AttemptID == attempt && done(ev) {
			return ev
		}
	}
}

// connect starts an attempt, answers its code prompt with code, and follows it until it settles.
func (n *liveNetd) connect(code string) (attempt string, final liveEvent, phases []string) {
	n.t.Helper()
	var started struct {
		Event liveEvent `json:"event"`
	}
	n.do(http.MethodPost, "/v1/profiles/"+liveProfile+"/connect",
		map[string]any{"secrets": map[string]string{"username": "alice", "password": "secret"}}, &started)
	attempt = started.Event.AttemptID
	final = n.follow(attempt, 40*time.Second, func(ev liveEvent) bool {
		if ev.Phase != "" {
			phases = append(phases, ev.Phase)
		}
		if ev.Challenge != nil {
			n.do(http.MethodPost, "/v1/challenges/"+ev.Challenge.ID+"/supply",
				map[string]any{"attempt_id": attempt, "secrets": map[string]string{"otp": code}}, nil)
		}
		return ev.State == "connected" || ev.State == "failed"
	})
	return attempt, final, phases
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
	_, got, _ := n.connect(code)
	if got.State != "failed" || got.Error == nil || got.Error.Code != want || got.Error.NextAction == "" {
		n.t.Errorf("got state %s error %+v, want %s; log %s", got.State, got.Error, want, n.log())
	}
}

func (n *liveNetd) expectConnected(ca, remote string) (attempt string) {
	n.t.Helper()
	n.saveProfile(ca, remote)
	attempt, got, phases := n.connect("123456")
	if got.State != "connected" {
		n.t.Fatalf("state %s error %+v log %s", got.State, got.Error, n.log())
	}
	for _, want := range []string{"contacting", "authenticating", "setting_up"} {
		if !slices.Contains(phases, want) {
			n.t.Errorf("step %q was never reported; saw %v", want, phases)
		}
	}
	return attempt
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
	attempt := netd.expectConnected(pki.ca, server)

	if log := netd.log(); log == "" || strings.Contains(log, "secret") {
		t.Errorf("the connection log is empty or carries the password: %q", log)
	}

	stopServer()
	wasUp := false
	netd.follow(attempt, 25*time.Second, func(ev liveEvent) bool {
		wasUp = wasUp || ev.State == "connected"
		return wasUp && ev.State != "connected"
	})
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
