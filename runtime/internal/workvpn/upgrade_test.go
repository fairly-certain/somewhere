package workvpn

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/updater"
	"golang.org/x/crypto/ssh"
)

type fakeGatewayClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeGatewayClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeGatewayClock) After(d time.Duration) <-chan time.Time {
	c.mu.Lock()
	c.now = c.now.Add(d)
	t := c.now
	c.mu.Unlock()
	ch := make(chan time.Time, 1)
	ch <- t
	return ch
}

type gatewayTestSigner struct {
	priv          ed25519.PrivateKey
	pub           ssh.PublicKey
	principal     string
	allowedSigner string
}

func newGatewayTestSigner(t *testing.T, principal string) gatewayTestSigner {
	t.Helper()
	pubRaw, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(pubRaw)
	if err != nil {
		t.Fatal(err)
	}
	pubLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	return gatewayTestSigner{
		priv:          priv,
		pub:           pub,
		principal:     principal,
		allowedSigner: principal + ` namespaces="sw-release" ` + pubLine,
	}
}

func (s gatewayTestSigner) trustRoots(now time.Time) *updater.TrustRootsConfig {
	return &updater.TrustRootsConfig{
		SchemaVersion: 1,
		Namespace:     updater.ReleaseNamespace,
		Signers: []updater.TrustRootSigner{{
			KeyID:         "gw-key-1",
			Principal:     s.principal,
			Status:        "active",
			ValidFrom:     now.Add(-time.Hour).UTC().Format(time.RFC3339),
			ValidUntil:    now.Add(24 * time.Hour).UTC().Format(time.RFC3339),
			AllowedSigner: s.allowedSigner,
		}},
	}
}

func (s gatewayTestSigner) sign(t *testing.T, message []byte, namespace string) []byte {
	t.Helper()
	sum := sha512.Sum512(message)
	signedPayload := struct {
		Namespace string
		Reserved  []byte
		HashAlg   string
		Hash      []byte
	}{
		Namespace: namespace,
		Reserved:  nil,
		HashAlg:   "sha512",
		Hash:      sum[:],
	}
	signedData := append([]byte("SSHSIG"), ssh.Marshal(signedPayload)...)
	signer, err := ssh.NewSignerFromKey(s.priv)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := signer.Sign(rand.Reader, signedData)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	buf.WriteString("SSHSIG")
	_ = binary.Write(&buf, binary.BigEndian, uint32(1))
	writeSSHBytes := func(b []byte) {
		_ = binary.Write(&buf, binary.BigEndian, uint32(len(b)))
		buf.Write(b)
	}
	writeSSHBytes(s.pub.Marshal())
	writeSSHBytes([]byte(namespace))
	writeSSHBytes(nil)
	writeSSHBytes([]byte("sha512"))
	writeSSHBytes(ssh.Marshal(sig))
	return pem.EncodeToMemory(&pem.Block{Type: "SSH SIGNATURE", Bytes: buf.Bytes()})
}

func buildGatewayELF64(t *testing.T, machine elf.Machine, tag string) []byte {
	t.Helper()
	var buf bytes.Buffer
	header := elf.Header64{
		Ident:     [elf.EI_NIDENT]byte{0x7f, 'E', 'L', 'F', byte(elf.ELFCLASS64), byte(elf.ELFDATA2LSB), byte(elf.EV_CURRENT)},
		Type:      uint16(elf.ET_EXEC),
		Machine:   uint16(machine),
		Version:   uint32(elf.EV_CURRENT),
		Ehsize:    64,
		Phentsize: 56,
		Shentsize: 64,
	}
	if err := binary.Write(&buf, binary.LittleEndian, header); err != nil {
		t.Fatal(err)
	}
	buf.WriteString(tag)
	return buf.Bytes()
}

func signedGatewayManifest(t *testing.T, signer gatewayTestSigner, releaseVersion string, binaryBytes []byte) ([]byte, []byte, string) {
	t.Helper()
	sum := sha256.Sum256(binaryBytes)
	m := updater.ReleaseManifest{
		SchemaVersion: updater.ManifestSchemaVersion,
		Version:       releaseVersion,
		Channel:       updater.ChannelLocal,
		Commit:        "1234567890abcdef",
		BuildDate:     "2026-11-26T20:00:00Z",
		Protocols:     updater.DefaultProtocols(),
		Platforms: map[string]updater.PlatformRelease{
			DefaultGatewayPlatform: {
				Components: map[string]updater.ComponentRelease{
					"sw-vpnd": {
						Binary:       "sw-vpnd",
						BinarySHA256: hex.EncodeToString(sum[:]),
						Size:         int64(len(binaryBytes)),
					},
				},
			},
		},
	}
	canonical, err := updater.EncodeReleaseManifest(m)
	if err != nil {
		t.Fatal(err)
	}
	_, _, digest, _, err := updater.ParseReleaseManifest(canonical)
	if err != nil {
		t.Fatal(err)
	}
	sig := signer.sign(t, canonical, updater.ReleaseNamespace)
	return canonical, sig, digest
}

type gatewayRunnerFunc func(ctx context.Context, cmd runner.Command) (runner.Result, error)

func (f gatewayRunnerFunc) Run(ctx context.Context, cmd runner.Command) (runner.Result, error) {
	return f(ctx, cmd)
}

func (gatewayRunnerFunc) Replace(runner.Command) error {
	return errors.New("Replace not implemented")
}

func startFakeHealthServer(t *testing.T, handler func() (int, Health)) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "fgw-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "h.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/health", func(w http.ResponseWriter, _ *http.Request) {
		status, body := handler()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(body)
	})
	srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return sock
}

func healthyGatewayReport(ver string) Health {
	return Health{
		Services: map[string]string{
			"tailscaled":      "active",
			"sw-vpnd":         "active",
			"forge-vpn-dns":   "active",
			"forge-vpn-proxy": "active",
			"forge-vpn-web":   "active",
		},
		Tunnel: "up",
		VPNDNS: "ok",
		Daemon: &contract.BuildInfo{Version: &ver, Commit: "oldcommit"},
	}
}

func TestUpgradeGatewayRejectsInvalidSignedManifestAndBinary(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	now := time.Date(2026, 11, 26, 20, 0, 0, 0, time.UTC)
	clk := &fakeGatewayClock{now: now}
	signer := newGatewayTestSigner(t, "release@forge.test")
	wrongSigner := newGatewayTestSigner(t, "untrusted@forge.test")

	validBin := buildGatewayELF64(t, elf.EM_X86_64, "sw-vpnd-v2")
	validPath := filepath.Join(dir, "sw-vpnd")
	if err := os.WriteFile(validPath, validBin, 0o755); err != nil {
		t.Fatal(err)
	}
	manifestRaw, sigRaw, _ := signedGatewayManifest(t, signer, "v1.1.0", validBin)

	neverRun := gatewayRunnerFunc(func(context.Context, runner.Command) (runner.Result, error) {
		t.Fatal("remote command must not run on rejected artifact")
		return runner.Result{}, errors.New("unexpected remote command")
	})

	// 1. Tampered manifest rejected.
	tampered := bytes.Replace(manifestRaw, []byte("v1.1.0"), []byte("v1.1.9"), 1)
	if _, err := UpgradeGateway(t.Context(), GatewayUpgradeOptions{
		Target:       "gw.example.ts.net",
		BinaryPath:   validPath,
		ManifestJSON: tampered,
		SignaturePEM: sigRaw,
		TrustRoots:   signer.trustRoots(now),
		Runner:       neverRun,
		Clock:        clk,
	}); err == nil || !strings.Contains(err.Error(), "SW_UPDATE_SIGNATURE_INVALID") {
		t.Fatalf("tampered manifest: got %v", err)
	}

	// 2. Wrong signature namespace rejected.
	wrongNS := signer.sign(t, manifestRaw, "other-namespace")
	if _, err := UpgradeGateway(t.Context(), GatewayUpgradeOptions{
		Target:       "gw.example.ts.net",
		BinaryPath:   validPath,
		ManifestJSON: manifestRaw,
		SignaturePEM: wrongNS,
		TrustRoots:   signer.trustRoots(now),
		Runner:       neverRun,
		Clock:        clk,
	}); err == nil || !strings.Contains(err.Error(), "SW_UPDATE_SIGNATURE_NAMESPACE") {
		t.Fatalf("wrong namespace: got %v", err)
	}

	// 3. Untrusted signer rejected.
	untrusted := wrongSigner.sign(t, manifestRaw, updater.ReleaseNamespace)
	if _, err := UpgradeGateway(t.Context(), GatewayUpgradeOptions{
		Target:       "gw.example.ts.net",
		BinaryPath:   validPath,
		ManifestJSON: manifestRaw,
		SignaturePEM: untrusted,
		TrustRoots:   signer.trustRoots(now),
		Runner:       neverRun,
		Clock:        clk,
	}); err == nil || !strings.Contains(err.Error(), "SW_UPDATE_SIGNER_UNKNOWN") {
		t.Fatalf("untrusted signer: got %v", err)
	}

	// 4. SHA-256 mismatch rejected.
	otherBin := buildGatewayELF64(t, elf.EM_X86_64, "sw-vpnd-different")
	otherPath := filepath.Join(dir, "sw-vpnd-other")
	if err := os.WriteFile(otherPath, otherBin, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := UpgradeGateway(t.Context(), GatewayUpgradeOptions{
		Target:       "gw.example.ts.net",
		BinaryPath:   otherPath,
		ManifestJSON: manifestRaw,
		SignaturePEM: sigRaw,
		TrustRoots:   signer.trustRoots(now),
		Runner:       neverRun,
		Clock:        clk,
	}); err == nil || !strings.Contains(err.Error(), "SW_UPDATE_CHECKSUM_MISMATCH") {
		t.Fatalf("sha256 mismatch: got %v", err)
	}

	// 5. Wrong ELF architecture rejected.
	armBin := buildGatewayELF64(t, elf.EM_AARCH64, "sw-vpnd-arm64")
	armPath := filepath.Join(dir, "sw-vpnd-arm64")
	if err := os.WriteFile(armPath, armBin, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := UpgradeGateway(t.Context(), GatewayUpgradeOptions{
		Target:     "gw.example.ts.net",
		BinaryPath: armPath,
		Runner:     neverRun,
		Clock:      clk,
	}); err == nil || !strings.Contains(err.Error(), "Linux amd64") {
		t.Fatalf("arm64 binary accepted: got %v", err)
	}
}

func TestUpgradeGatewaySignedSuccessWithHealthPoll(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	now := time.Date(2026, 11, 26, 20, 0, 0, 0, time.UTC)
	clk := &fakeGatewayClock{now: now}
	signer := newGatewayTestSigner(t, "release@forge.test")
	evidenceHome := t.TempDir()

	v2Bin := buildGatewayELF64(t, elf.EM_X86_64, "sw-vpnd-v1.1.0")
	v2Path := filepath.Join(dir, "sw-vpnd")
	if err := os.WriteFile(v2Path, v2Bin, 0o755); err != nil {
		t.Fatal(err)
	}
	manifestRaw, sigRaw, wantDigest := signedGatewayManifest(t, signer, "v1.1.0", v2Bin)

	var swapped atomic.Bool
	var postSwapPolls atomic.Int32
	sock := startFakeHealthServer(t, func() (int, Health) {
		if !swapped.Load() {
			return http.StatusOK, healthyGatewayReport("v1.0.0")
		}
		if postSwapPolls.Add(1) < 2 {
			// First post-swap poll still restarting -> 503.
			return http.StatusServiceUnavailable, Health{}
		}
		h := healthyGatewayReport("v1.1.0")
		// Expected advisory after upgrade must not trip health gate.
		h.Problems = []string{"the VPN control service runs an older build; it changes at its next restart, which needs a fresh code"}
		return http.StatusOK, h
	})

	run := gatewayRunnerFunc(func(_ context.Context, cmd runner.Command) (runner.Result, error) {
		if cmd.Name == "tailscale" && strings.Contains(strings.Join(cmd.Args, " "), "sw-vpnd.previous") && strings.Contains(strings.Join(cmd.Args, " "), "reconfigure") {
			swapped.Store(true)
			return runner.Result{}, nil
		}
		return runner.Result{}, errors.New("unexpected command")
	})

	res, err := UpgradeGateway(t.Context(), GatewayUpgradeOptions{
		Target:        "forge-work-vpn.example.ts.net",
		BinaryPath:    v2Path,
		ManifestJSON:  manifestRaw,
		SignaturePEM:  sigRaw,
		TrustRoots:    signer.trustRoots(now),
		EvidenceHome:  evidenceHome,
		Runner:        run,
		HealthSocket:  sock,
		Clock:         clk,
		HealthTimeout: 500 * time.Millisecond,
		HealthPoll:    50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("UpgradeGateway failed: %v", err)
	}
	if !res.Upgraded || res.RolledBack || res.FromVersion != "v1.0.0" || res.ToVersion != "v1.1.0" ||
		res.ManifestDigest != wantDigest || res.Signer != "release@forge.test" {
		t.Fatalf("unexpected upgrade result: %+v", res)
	}
	if _, err := os.Stat(updater.UpgradeEvidencePath(evidenceHome)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected rollback evidence on healthy upgrade: %v", err)
	}
}

func TestUpgradeGatewayInjectedHealthFailureRollsBackAndEmitsEvidence(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	now := time.Date(2026, 11, 26, 20, 0, 0, 0, time.UTC)
	clk := &fakeGatewayClock{now: now}
	signer := newGatewayTestSigner(t, "release@forge.test")
	evidenceHome := t.TempDir()

	v2Bin := buildGatewayELF64(t, elf.EM_X86_64, "sw-vpnd-broken-v1.1.0")
	v2Path := filepath.Join(dir, "sw-vpnd")
	if err := os.WriteFile(v2Path, v2Bin, 0o755); err != nil {
		t.Fatal(err)
	}
	manifestRaw, sigRaw, wantDigest := signedGatewayManifest(t, signer, "v1.1.0", v2Bin)

	// State transitions: 0 = healthy v1.0.0, 1 = broken v1.1.0, 2 = rolled back v1.0.0.
	var phase atomic.Int32
	var rollbackCalls atomic.Int32
	sock := startFakeHealthServer(t, func() (int, Health) {
		switch phase.Load() {
		case 0:
			return http.StatusOK, healthyGatewayReport("v1.0.0")
		case 1:
			bad := healthyGatewayReport("v1.1.0")
			bad.Services["forge-vpn-proxy"] = "failed"
			bad.Problems = []string{"forge-vpn-proxy is failed"}
			return http.StatusOK, bad
		default:
			return http.StatusOK, healthyGatewayReport("v1.0.0")
		}
	})

	run := gatewayRunnerFunc(func(_ context.Context, cmd runner.Command) (runner.Result, error) {
		joined := strings.Join(cmd.Args, " ")
		switch {
		case strings.Contains(joined, "test -x $d/sw-vpnd.previous"):
			rollbackCalls.Add(1)
			phase.Store(2)
			return runner.Result{}, nil
		case strings.Contains(joined, "$d/sw-vpnd reconfigure"):
			phase.Store(1)
			return runner.Result{}, nil
		default:
			return runner.Result{}, errors.New("unexpected command: " + joined)
		}
	})

	res, err := UpgradeGateway(t.Context(), GatewayUpgradeOptions{
		Target:        "forge-work-vpn.example.ts.net",
		BinaryPath:    v2Path,
		ManifestJSON:  manifestRaw,
		SignaturePEM:  sigRaw,
		TrustRoots:    signer.trustRoots(now),
		EvidenceHome:  evidenceHome,
		Runner:        run,
		HealthSocket:  sock,
		Clock:         clk,
		HealthTimeout: 200 * time.Millisecond,
		HealthPoll:    50 * time.Millisecond,
	})
	if err == nil || !strings.Contains(err.Error(), "SW_VPN_UPGRADE") {
		t.Fatalf("expected SW_VPN_UPGRADE rollback error, got err=%v res=%+v", err, res)
	}
	if res.Upgraded || !res.RolledBack || rollbackCalls.Load() != 1 {
		t.Fatalf("expected automatic .previous rollback: res=%+v rollbackCalls=%d", res, rollbackCalls.Load())
	}

	raw, err := os.ReadFile(updater.UpgradeEvidencePath(evidenceHome))
	if err != nil {
		t.Fatalf("read gateway rollback evidence: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 1 {
		t.Fatalf("want 1 NDJSON evidence line, got %d:\n%s", len(lines), raw)
	}
	var packet updater.UpgradeEvidence
	if err := json.Unmarshal([]byte(lines[0]), &packet); err != nil {
		t.Fatalf("decode evidence packet: %v", err)
	}
	if packet.SchemaVersion != updater.EvidenceSchemaVersion ||
		packet.Kind != updater.EvidenceKindGatewayRolled ||
		packet.FromVersion != "v1.0.0" ||
		packet.ToVersion != "v1.1.0" ||
		packet.ManifestDigest != wantDigest ||
		packet.Target != "forge-work-vpn.example.ts.net" ||
		!packet.RollbackOK {
		t.Fatalf("unexpected gateway rollback evidence: %+v", packet)
	}
}

func TestRollbackGatewayRestoresPreviousAndEmitsEvidence(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 26, 20, 0, 0, 0, time.UTC)
	clk := &fakeGatewayClock{now: now}
	evidenceHome := t.TempDir()

	var restored atomic.Bool
	sock := startFakeHealthServer(t, func() (int, Health) {
		if !restored.Load() {
			return http.StatusServiceUnavailable, Health{}
		}
		return http.StatusOK, healthyGatewayReport("v1.0.0")
	})
	run := gatewayRunnerFunc(func(_ context.Context, cmd runner.Command) (runner.Result, error) {
		joined := strings.Join(cmd.Args, " ")
		if !strings.Contains(joined, "test -x $d/sw-vpnd.previous") {
			return runner.Result{}, errors.New("unexpected command: " + joined)
		}
		restored.Store(true)
		return runner.Result{}, nil
	})

	res, err := RollbackGateway(t.Context(), GatewayRollbackOptions{
		Target:        "forge-work-vpn.example.ts.net",
		Runner:        run,
		HealthSocket:  sock,
		Clock:         clk,
		HealthTimeout: 200 * time.Millisecond,
		HealthPoll:    50 * time.Millisecond,
		EvidenceHome:  evidenceHome,
		FromVersion:   "v1.0.0",
		ToVersion:     "v1.1.0",
	})
	if err != nil {
		t.Fatalf("RollbackGateway failed: %v", err)
	}
	if res.Upgraded || !res.RolledBack || res.Health == nil {
		t.Fatalf("unexpected rollback result: %+v", res)
	}

	raw, err := os.ReadFile(updater.UpgradeEvidencePath(evidenceHome))
	if err != nil {
		t.Fatalf("read rollback evidence: %v", err)
	}
	var packet updater.UpgradeEvidence
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(raw))), &packet); err != nil {
		t.Fatalf("decode rollback evidence: %v", err)
	}
	if packet.Kind != updater.EvidenceKindGatewayRolled || !packet.RollbackOK || packet.Target != "forge-work-vpn.example.ts.net" {
		t.Fatalf("unexpected rollback packet: %+v", packet)
	}
}
