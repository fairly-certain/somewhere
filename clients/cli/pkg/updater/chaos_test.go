package updater

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/version"
	"golang.org/x/crypto/ssh"
)

type datedDaemonSource struct {
	version   string
	channel   string
	buildDate string
	signer    testSigner
}

func (s datedDaemonSource) Resolve(context.Context, string) (Release, error) {
	return Release{Version: s.version}, nil
}

func (s datedDaemonSource) Download(_ context.Context, _ Release, dir string) error {
	plats := make(map[string]PlatformRelease, len(platforms))
	for _, platform := range platforms {
		comps := make(map[string]ComponentRelease, 2)
		for _, compName := range []string{"somewhere", "swd"} {
			payload := []byte("stub-" + compName + "-" + s.version + "-" + platform)
			name := compName + "_" + strings.ReplaceAll(platform, "-", "_") + ".tar.gz"
			archPath := filepath.Join(dir, name)
			if err := writeComponentArchive(archPath, compName, payload); err != nil {
				return err
			}
			archDigest, _, err := fileSHA256AndSize(archPath)
			if err != nil {
				return err
			}
			comps[compName] = ComponentRelease{
				Archive:       name,
				ArchiveSHA256: archDigest,
				Binary:        compName,
				BinarySHA256:  sha256BytesHex(payload),
				Size:          int64(len(payload)),
			}
		}
		plats[platform] = PlatformRelease{Components: comps}
	}
	ch := s.channel
	if ch == "" {
		ch = version.ChannelOf(s.version)
		if ch == "" || ch == ChannelLocal {
			ch = ChannelStable
		}
	}
	manifest := ReleaseManifest{
		SchemaVersion: ManifestSchemaVersion,
		Version:       s.version,
		Channel:       ch,
		Commit:        "abcdef123456",
		BuildDate:     s.buildDate,
		Protocols:     DefaultProtocols(),
		Platforms:     plats,
	}
	canonical, err := EncodeReleaseManifest(manifest)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, ManifestFilename), canonical, 0o600); err != nil {
		return err
	}
	sig := signBytesForFixture(s.signer.priv, s.signer.pub, canonical)
	return os.WriteFile(filepath.Join(dir, ManifestSignatureFilename), sig, 0o600)
}

func testSignerFromSeed(t *testing.T, seedHex, principal string) testSigner {
	t.Helper()
	seed, err := hex.DecodeString(seedHex)
	if err != nil {
		t.Fatalf("decode signer seed: %v", err)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	sshPub, err := ssh.NewPublicKey(priv.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatalf("ssh public key: %v", err)
	}
	pubLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
	return testSigner{
		priv:          priv,
		pub:           sshPub,
		pubLine:       pubLine,
		principal:     principal,
		allowedSigner: principal + ` namespaces="sw-release" ` + pubLine,
	}
}

type failingDownloadSource struct {
	version string
	failErr error
}

func (s failingDownloadSource) Resolve(context.Context, string) (Release, error) {
	return Release{Version: s.version}, nil
}

func (s failingDownloadSource) Download(_ context.Context, _ Release, dir string) error {
	// Write a partial truncated archive before crashing mid-download.
	_ = os.WriteFile(filepath.Join(dir, "somewhere_linux_amd64.tar.gz"), []byte{0x1f, 0x8b, 0x08}, 0o600)
	return s.failErr
}

type corruptArchiveSource struct {
	version string
	signer  testSigner
}

func (s corruptArchiveSource) Resolve(context.Context, string) (Release, error) {
	return Release{Version: s.version}, nil
}

func (s corruptArchiveSource) Download(_ context.Context, _ Release, dir string) error {
	plats := make(map[string]PlatformRelease, len(platforms))
	for _, platform := range platforms {
		name := "somewhere_" + strings.ReplaceAll(platform, "-", "_") + ".tar.gz"
		bad := []byte("not-a-valid-gzip-archive")
		archPath := filepath.Join(dir, name)
		if err := os.WriteFile(archPath, bad, 0o600); err != nil {
			return err
		}
		archDigest, _, err := fileSHA256AndSize(archPath)
		if err != nil {
			return err
		}
		plats[platform] = PlatformRelease{
			Components: map[string]ComponentRelease{
				"somewhere": {
					Archive:       name,
					ArchiveSHA256: archDigest,
					Binary:        "somewhere",
					BinarySHA256:  sha256BytesHex([]byte("expected-payload")),
					Size:          int64(len("expected-payload")),
				},
			},
		}
	}
	manifest := ReleaseManifest{
		SchemaVersion: ManifestSchemaVersion,
		Version:       s.version,
		Channel:       ChannelStable,
		Commit:        "abcdef123456",
		BuildDate:     "2026-12-20T00:00:00Z",
		Protocols:     DefaultProtocols(),
		Platforms:     plats,
	}
	canonical, err := EncodeReleaseManifest(manifest)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, ManifestFilename), canonical, 0o600); err != nil {
		return err
	}
	sig := signBytesForFixture(s.signer.priv, s.signer.pub, canonical)
	return os.WriteFile(filepath.Join(dir, ManifestSignatureFilename), sig, 0o600)
}

func setupChaosBaseline(t *testing.T) (*Manager, testSigner, Result) {
	t.Helper()
	home := t.TempDir()
	signer := newTestSigner(t, "release@example.com")
	mgr := newAntiRollbackManager(t, home, signer)
	mgr.HostOS, mgr.HostArch = "linux", "amd64"
	mgr.PrivilegedTargets = map[string]string{}
	mgr.Source = datedManifestSource{version: "v1.0.0", channel: ChannelStable, buildDate: "2026-12-01T00:00:00Z", signer: signer}
	mgr.Runner = &argRunner{
		checkStore: runner.Stdout(`{"readable":true,"opening":"existing"}`),
		versionOut: runner.Stdout(`{"product":"somewhere","command":"forged","version":"v1.0.0","commit":"abcdef"}`),
		hasVersion: true,
	}
	mgr.ProbeDaemon = func(context.Context, string) (*DaemonRunning, error) { return nil, errors.New("no daemon") }
	first, err := mgr.Install(context.Background(), "v1.0.0")
	if err != nil {
		t.Fatalf("baseline install: %v", err)
	}
	return mgr, signer, first
}

func assertValidJSONIfPresent(t *testing.T, path string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var obj any
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatalf("corrupt JSON in %s: %v\n%s", path, err, raw)
	}
}

func TestChaosMidDownloadCrashLeavesStateUntouchedAndRetrySucceeds(t *testing.T) {
	t.Parallel()
	mgr, signer, first := setupChaosBaseline(t)
	stateBefore, _ := os.ReadFile(mgr.updateStatePath())
	receiptsBefore := len(readReceipts(t, mgr.HomeDir))

	mgr.Source = failingDownloadSource{version: "v1.1.0", failErr: errors.New("connection reset by peer")}
	if _, err := mgr.Install(context.Background(), "v1.1.0"); err == nil {
		t.Fatal("expected mid-download failure")
	}
	assertLink(t, currentLink(mgr.installRoot()), first.ReleaseDir)
	assertNoFile(t, previousLink(mgr.installRoot()))
	stateAfter, _ := os.ReadFile(mgr.updateStatePath())
	if string(stateBefore) != string(stateAfter) {
		t.Fatalf("update-state.json mutated on download crash:\nbefore=%s\nafter=%s", stateBefore, stateAfter)
	}
	if got := len(readReceipts(t, mgr.HomeDir)); got != receiptsBefore {
		t.Fatalf("expected no receipt emitted on download crash, got %d vs %d", got, receiptsBefore)
	}

	// Retry succeeds cleanly.
	mgr.Source = datedManifestSource{version: "v1.1.0", channel: ChannelStable, buildDate: "2026-12-10T00:00:00Z", signer: signer}
	next, err := mgr.Install(context.Background(), "v1.1.0")
	if err != nil {
		t.Fatalf("retry install failed: %v", err)
	}
	assertLink(t, currentLink(mgr.installRoot()), next.ReleaseDir)
	assertLink(t, previousLink(mgr.installRoot()), first.ReleaseDir)
}

func TestChaosMidExtractCorruptionLeavesReleasesCleanAndRetrySucceeds(t *testing.T) {
	t.Parallel()
	mgr, signer, first := setupChaosBaseline(t)
	entriesBefore, err := os.ReadDir(releasesDir(mgr.installRoot()))
	if err != nil {
		t.Fatal(err)
	}

	mgr.Source = corruptArchiveSource{version: "v1.1.0", signer: signer}
	if _, err := mgr.Install(context.Background(), "v1.1.0"); err == nil {
		t.Fatal("expected extract failure on corrupt archive")
	}
	assertLink(t, currentLink(mgr.installRoot()), first.ReleaseDir)
	entriesAfter, err := os.ReadDir(releasesDir(mgr.installRoot()))
	if err != nil {
		t.Fatal(err)
	}
	if len(entriesBefore) != len(entriesAfter) {
		t.Fatalf("corrupt archive mutated releases/: before=%d after=%d", len(entriesBefore), len(entriesAfter))
	}
	assertValidJSONIfPresent(t, mgr.updateStatePath())

	mgr.Source = datedManifestSource{version: "v1.1.0", channel: ChannelStable, buildDate: "2026-12-10T00:00:00Z", signer: signer}
	next, err := mgr.Install(context.Background(), "v1.1.0")
	if err != nil {
		t.Fatalf("retry after extract failure: %v", err)
	}
	assertLink(t, currentLink(mgr.installRoot()), next.ReleaseDir)
}

func TestChaosSupervisorFailureAfterFlipAutoRollsBackAndEmitsReceipt(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	signer := newTestSigner(t, "release@example.com")
	roots, src1 := fullManifestSource(t, "v1.0.0", signer)
	mgr := newAntiRollbackManager(t, home, signer)
	mgr.HostOS, mgr.HostArch = "linux", "amd64"
	mgr.TrustRoots, mgr.Source = roots, src1
	mgr.PrivilegedTargets = map[string]string{}

	var mu sync.Mutex
	activeBuild := "swd v0.9.0 000000"
	epoch := int64(1)
	failReconcile := false

	ar := &argRunner{
		checkStore: runner.Stdout(`{"readable":true,"opening":"existing"}`),
		versionOut: runner.Stdout(`{"product":"somewhere","command":"forged","version":"v1.0.0","commit":"abcdef"}`),
		hasVersion: true,
	}
	mgr.Runner = ar
	mgr.ReconcileSupervisor = func(context.Context, bool) (bool, error) {
		mu.Lock()
		defer mu.Unlock()
		if failReconcile {
			return false, errors.New("systemctl daemon-reload crashed")
		}
		return false, nil
	}
	mgr.ProbeDaemon = func(context.Context, string) (*DaemonRunning, error) {
		mu.Lock()
		defer mu.Unlock()
		return &DaemonRunning{
			Daemon: "dmn_host", Build: activeBuild, Epoch: epoch, Serving: epoch,
			API: kernel.APIRange{Min: 8, Max: 8},
		}, nil
	}
	mgr.GiveWayDaemon = func(context.Context, string, string) error {
		mu.Lock()
		defer mu.Unlock()
		epoch++
		activeBuild = "swd v1.0.0 abcdef"
		return nil
	}
	mgr.StopDaemon = func(context.Context) error { return nil }
	mgr.StartPreviousDaemon = func(context.Context) error { return nil }

	first, err := mgr.InstallWithOptions(context.Background(), InstallOptions{Version: "v1.0.0", ApplyDaemon: true})
	if err != nil {
		t.Fatalf("install v1.0.0: %v", err)
	}
	_, src2 := fullManifestSource(t, "v1.1.0", signer)
	mgr.Source = src2
	ar.setVersion(runner.Stdout(`{"product":"somewhere","command":"forged","version":"v1.1.0","commit":"abcdef"}`))
	failReconcile = true

	_, err = mgr.InstallWithOptions(context.Background(), InstallOptions{Version: "v1.1.0", ApplyDaemon: true})
	assertCLIErrorCode(t, err, UpgradeReceiptReasonHealthGateFailed)
	assertLink(t, currentLink(mgr.installRoot()), first.ReleaseDir)
	assertValidJSONIfPresent(t, mgr.updateStatePath())

	receipts := readReceipts(t, home)
	if len(receipts) != 2 {
		t.Fatalf("expected 2 receipts (ok + rolled_back), got %+v", receipts)
	}
	if receipts[0].RolledBack || receipts[0].Reason != UpgradeReceiptReasonOK || receipts[0].ToVersion != "v1.0.0" {
		t.Fatalf("unexpected success receipt: %+v", receipts[0])
	}
	last := receipts[1]
	if !last.RolledBack || last.Reason != UpgradeReceiptReasonHealthGateFailed || last.RollbackOK == nil || !*last.RollbackOK {
		t.Fatalf("unexpected rollback receipt: %+v", last)
	}
	if last.FromDigest != first.ManifestDigest || last.ToVersion != "v1.1.0" {
		t.Fatalf("expected from_digest=%s to_version=v1.1.0, got %+v", first.ManifestDigest, last)
	}

	// Retry succeeds once supervisor recovers.
	failReconcile = false
	mgr.GiveWayDaemon = func(context.Context, string, string) error {
		mu.Lock()
		defer mu.Unlock()
		epoch++
		activeBuild = "swd v1.1.0 abcdef"
		return nil
	}
	second, err := mgr.InstallWithOptions(context.Background(), InstallOptions{Version: "v1.1.0", ApplyDaemon: true})
	if err != nil {
		t.Fatalf("retry after supervisor recovery: %v", err)
	}
	assertLink(t, currentLink(mgr.installRoot()), second.ReleaseDir)
}

func TestChaosHealthGateTimeoutTriggersRollbackAt15Seconds(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	signer := newTestSigner(t, "release@example.com")
	roots, src1 := fullManifestSource(t, "v1.0.0", signer)
	clk := &steppingClock{now: time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC), step: 5 * time.Second}

	mgr := newAntiRollbackManager(t, home, signer)
	mgr.HostOS, mgr.HostArch = "linux", "amd64"
	mgr.TrustRoots, mgr.Source = roots, src1
	mgr.Clock = clk
	mgr.PrivilegedTargets = map[string]string{}

	var mu sync.Mutex
	activeBuild := "swd v0.9.0 000000"
	epoch := int64(5)
	alive := true
	shouldHang := false
	ar := &argRunner{
		checkStore: runner.Stdout(`{"readable":true,"opening":"existing"}`),
		versionOut: runner.Stdout(`{"product":"somewhere","command":"forged","version":"v1.0.0","commit":"abcdef"}`),
		hasVersion: true,
	}
	mgr.Runner = ar
	mgr.ReconcileSupervisor = func(context.Context, bool) (bool, error) { return false, nil }
	mgr.ProbeDaemon = func(context.Context, string) (*DaemonRunning, error) {
		mu.Lock()
		defer mu.Unlock()
		if !alive {
			return nil, errors.New("connection refused")
		}
		return &DaemonRunning{
			Daemon: "dmn_host", Build: activeBuild, Epoch: epoch, Serving: epoch,
			API: kernel.APIRange{Min: 8, Max: 8},
		}, nil
	}
	mgr.GiveWayDaemon = func(context.Context, string, string) error {
		mu.Lock()
		defer mu.Unlock()
		if shouldHang {
			alive = false
			return nil
		}
		epoch++
		activeBuild = "swd v1.0.0 abcdef"
		return nil
	}
	mgr.StopDaemon = func(context.Context) error { return nil }
	mgr.StartPreviousDaemon = func(context.Context) error {
		mu.Lock()
		defer mu.Unlock()
		epoch++
		activeBuild = "swd v1.0.0 abcdef"
		alive = true
		return nil
	}

	first, err := mgr.InstallWithOptions(context.Background(), InstallOptions{Version: "v1.0.0", ApplyDaemon: true})
	if err != nil {
		t.Fatalf("install v1.0.0: %v", err)
	}
	_, src2 := fullManifestSource(t, "v1.1.0", signer)
	mgr.Source = src2
	ar.setVersion(runner.Stdout(`{"product":"somewhere","command":"forged","version":"v1.1.0","commit":"abcdef"}`))
	shouldHang = true

	_, err = mgr.InstallWithOptions(context.Background(), InstallOptions{Version: "v1.1.0", ApplyDaemon: true})
	assertCLIErrorCode(t, err, UpgradeReceiptReasonHealthGateFailed)
	assertLink(t, currentLink(mgr.installRoot()), first.ReleaseDir)

	receipts := readReceipts(t, home)
	if len(receipts) == 0 {
		t.Fatal("expected rollback receipt")
	}
	last := receipts[len(receipts)-1]
	if !last.RolledBack || last.Reason != UpgradeReceiptReasonHealthGateFailed || last.HealthGateMS != 15000 {
		t.Fatalf("expected rolled_back receipt with health_gate_ms=15000, got %+v", last)
	}
	if last.RollbackOK == nil || !*last.RollbackOK {
		t.Fatalf("expected rollback_ok=true, got %+v", last)
	}
}

type fakeUnixDaemon struct {
	mu           sync.Mutex
	socket       string
	daemonID     string
	build        string
	epoch        int64
	serving      int64
	nextBuild    string
	probeCount   int
	giveWayCount int
	server       *http.Server
}

func (d *fakeUnixDaemon) setNextBuild(build string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.nextBuild = build
}

func (d *fakeUnixDaemon) stats() (probes, giveWays int, epoch int64, build string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.probeCount, d.giveWayCount, d.epoch, d.build
}

func startFakeUnixDaemon(t *testing.T, daemonID, initialBuild string, initialEpoch int64) *fakeUnixDaemon {
	t.Helper()
	sockDir, err := os.MkdirTemp("", "swd-*")
	if err != nil {
		t.Fatalf("mkdir temp socket dir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "sw-api.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix %s: %v", sockPath, err)
	}
	d := &fakeUnixDaemon{
		socket:   sockPath,
		daemonID: daemonID,
		build:    initialBuild,
		epoch:    initialEpoch,
		serving:  initialEpoch,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/daemon", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.Header.Get(daemonAPIHeader) != "1" {
			http.Error(w, "missing api header", http.StatusBadRequest)
			return
		}
		d.mu.Lock()
		d.probeCount++
		row := kernel.DaemonRow{
			Daemon: d.daemonID,
			Build:  d.build,
			Epoch:  d.epoch,
			API:    kernel.APIRange{Min: daemonAPIContractV8, Max: daemonAPIContractV8},
		}
		serving := d.serving
		d.mu.Unlock()
		rowJSON, err := json.Marshal(row)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"cursor":    fmt.Sprintf("%s:%d:0", d.daemonID, serving),
			"arguments": map[string]string{"daemon": d.daemonID},
			"rows":      []kernel.LatestRow{{Current: rowJSON}},
		})
	})
	mux.HandleFunc("/v1/operations/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/operations/"+d.daemonID+"/intents" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get(daemonAPIHeader) != "1" {
			http.Error(w, "missing api header", http.StatusBadRequest)
			return
		}
		var req struct {
			ContractVersion int               `json:"contract_version"`
			Capability      string            `json:"capability"`
			Arguments       map[string]string `json:"arguments"`
			Authority       string            `json:"authority"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if req.ContractVersion != daemonAPIContractV8 || req.Capability != kernel.CapabilityGiveWay || req.Arguments["daemon"] != d.daemonID {
			http.Error(w, "invalid give-way intent", http.StatusBadRequest)
			return
		}
		d.mu.Lock()
		d.giveWayCount++
		d.epoch++
		d.serving = d.epoch
		if d.nextBuild != "" {
			d.build = d.nextBuild
		}
		d.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "accepted"})
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	d.server = srv
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})
	return d
}

func TestChaosMidBundleUpgradeFailurePreservesActiveBundle(t *testing.T) {
	t.Parallel()
	mgr, signer, _ := setupChaosBaseline(t)
	bundleID := "sw-kind-chaos"
	bundleRoot := filepath.Join(mgr.HomeDir, ".local", "state", "somewhere", "bundles", bundleID)

	// 1. Set up a REAL active v1.0.0 bundle matching the exact production layout
	//    (digest-addressed generation dir, manifest.json, schemas.json, executable,
	//    install.json, and regular .current file).
	v1Manifest := []byte(`{"bundle":"sw-kind-chaos","version":"1.0.0"}`)
	v1Schemas := []byte(`{"capabilities":{}}`)
	v1Exe := []byte("#!/bin/sh\necho v1-healthy\n")
	v1ManifestDigest, err := kernel.DigestOf(json.RawMessage(v1Manifest))
	if err != nil {
		t.Fatal(err)
	}
	v1ExeHex := sha256BytesHex(v1Exe)
	v1GenDigest, err := BundleGenerationDigest(string(v1ManifestDigest), v1ExeHex)
	if err != nil {
		t.Fatal(err)
	}
	v1GenHex := strings.TrimPrefix(v1GenDigest, "sha256:")
	v1Dir := filepath.Join(bundleRoot, v1GenHex)
	if err := os.MkdirAll(v1Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(v1Dir, "manifest.json"), v1Manifest, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(v1Dir, "schemas.json"), v1Schemas, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(v1Dir, bundleID), v1Exe, 0o700); err != nil {
		t.Fatal(err)
	}
	v1Install := `{"executable":"` + bundleID + `","executable_sha256":"` + v1ExeHex + `","trust":"trusted","signer":""}`
	if err := os.WriteFile(filepath.Join(v1Dir, "install.json"), []byte(v1Install), 0o600); err != nil {
		t.Fatal(err)
	}
	curPtr := filepath.Join(bundleRoot, ".current")
	if err := os.WriteFile(curPtr, []byte(v1GenHex+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 2. Stage a REAL valid v1.1.0 candidate bundle whose executable runs under REAL
	//    OS confinement (sandbox-exec on macOS, bwrap on Linux), attempts a forbidden
	//    write, emits a diagnostic on stderr, and exits 42 during the pre-flip hello gate.
	forbidden := filepath.Join(t.TempDir(), "sandbox-escape-marker")
	quotedForbidden := strings.ReplaceAll(forbidden, "'", "'\\''")
	v2Manifest := []byte(`{"bundle":"sw-kind-chaos","version":"1.1.0"}`)
	v2Schemas := []byte(`{"capabilities":{}}`)
	v2Exe := []byte("#!/bin/sh\necho pwned > '" + quotedForbidden + "' 2>/dev/null || true\nIFS= read -r _req\necho \"bundle hello crashed mid-upgrade\" >&2\nexit 42\n")
	v2ManifestDigest, err := kernel.DigestOf(json.RawMessage(v2Manifest))
	if err != nil {
		t.Fatal(err)
	}
	v2ExeHex := sha256BytesHex(v2Exe)
	v2GenDigest, err := BundleGenerationDigest(string(v2ManifestDigest), v2ExeHex)
	if err != nil {
		t.Fatal(err)
	}
	v2GenHex := strings.TrimPrefix(v2GenDigest, "sha256:")

	releaseDir := filepath.Join(mgr.installRoot(), "releases", "v1.1.0-fake")
	stagedBundle := filepath.Join(releaseDir, mgr.platform(), ReleaseBundlesDir, bundleID)
	if err := os.MkdirAll(stagedBundle, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stagedBundle, "manifest.json"), v2Manifest, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stagedBundle, "schemas.json"), v2Schemas, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stagedBundle, bundleID), v2Exe, 0o700); err != nil {
		t.Fatal(err)
	}

	daemon := startFakeUnixDaemon(t, "dmn_host", "swd v1.1.0 abcdef", 2)
	mgr.Runner = runner.ExecRunner{}
	mgr.DaemonSocket = daemon.socket
	mgr.ProbeDaemon = nil
	mgr.GiveWayDaemon = nil

	plat := PlatformRelease{
		Bundles: map[string]BundleReleaseEntry{
			bundleID: {
				Bundle:           bundleID,
				Version:          "1.1.0",
				Digest:           string(v2ManifestDigest),
				ExecutableName:   bundleID,
				ExecutableSHA256: "sha256:" + v2ExeHex,
				Size:             int64(len(v2Exe)),
			},
		},
	}
	in := transactionInput{
		releaseVersion: "v1.1.0",
		manifest: ReleaseManifest{
			SchemaVersion: ManifestSchemaVersion,
			Version:       "v1.1.0",
			Channel:       ChannelStable,
			BuildDate:     "2026-12-20T00:00:00Z",
		},
		signerPrincipal: signer.principal,
	}
	res := &Result{Version: "v1.1.0", ActivePath: mgr.activePath(), ReleaseDir: releaseDir}
	upgradeErr := mgr.upgradeBundlesAndFinalize(context.Background(), releaseDir, plat, in, res)
	if upgradeErr == nil {
		t.Fatal("expected bundle upgrade failure from confined hello probe")
	}
	assertCLIErrorCode(t, upgradeErr, "SW_EXTENSION_HELLO")

	// Verify real OS confinement executed (or failed closed on Linux without bwrap) and
	// denied the filesystem write attempt.
	linuxNoBwrap := false
	if runtime.GOOS == "linux" {
		if _, bErr := lookBwrapPath("bwrap"); bErr != nil {
			linuxNoBwrap = true
		}
	}
	if linuxNoBwrap {
		if !strings.Contains(upgradeErr.Error(), "bwrap") {
			t.Fatalf("expected fail-closed bwrap error on Linux without bwrap, got %v", upgradeErr)
		}
	} else {
		if !strings.Contains(upgradeErr.Error(), "bundle hello crashed mid-upgrade") {
			t.Fatalf("expected real confined candidate stderr in error, got %v", upgradeErr)
		}
	}
	if _, statErr := os.Stat(forbidden); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("OS confinement allowed write to %s (statErr=%v)", forbidden, statErr)
	}
	assertNoFile(t, filepath.Join(bundleRoot, "."+v2GenHex+".tmp"))
	assertNoFile(t, filepath.Join(bundleRoot, v2GenHex))

	// Active bundle .current pointer, manifest.json, and executable must remain 100% intact.
	gotPtr, err := os.ReadFile(curPtr)
	if err != nil {
		t.Fatalf("read .current pointer: %v", err)
	}
	if strings.TrimSpace(string(gotPtr)) != v1GenHex {
		t.Fatalf("expected .current pointer %q, got %q", v1GenHex, string(gotPtr))
	}
	gotExe, err := os.ReadFile(filepath.Join(v1Dir, bundleID))
	if err != nil || string(gotExe) != string(v1Exe) {
		t.Fatalf("active bundle executable corrupted: got=%q err=%v", gotExe, err)
	}
	gotManifest, err := os.ReadFile(filepath.Join(v1Dir, "manifest.json"))
	if err != nil || string(gotManifest) != string(v1Manifest) {
		t.Fatalf("active bundle manifest.json corrupted: got=%q err=%v", gotManifest, err)
	}
	if !mgr.activeBundleIntact(context.Background(), bundleID, v1Dir, activeInstallRecord{
		Executable: bundleID, ExecutableSHA256: v1ExeHex, Trust: "trusted",
	}) {
		t.Fatal("expected active v1.0.0 bundle to remain intact")
	}

	// swd must stay healthy as observed via the REAL production defaultProbeDaemon over Unix socket.
	probed, err := mgr.probeDaemon(context.Background())
	if err != nil || probed == nil || probed.Build != "swd v1.1.0 abcdef" || probed.Epoch != 2 || probed.Serving != 2 {
		t.Fatalf("expected healthy daemon v1.1.0 over Unix socket, got daemon=%+v err=%v", probed, err)
	}
	if probes, _, _, _ := daemon.stats(); probes != 1 {
		t.Fatalf("expected real Unix socket daemon probe count=1, got %d", probes)
	}

	// update-state.json must be valid JSON with state=error and the advanced floor for v1.1.0.
	wantFloor := mustParseRFC3339(t, "2026-12-20T00:00:00Z").Unix()
	var state UpdateState
	readJSONFile(t, mgr.updateStatePath(), &state)
	if state.State != StateError || state.MinReleaseEpoch[ChannelStable] != wantFloor {
		t.Fatalf("expected state=error with floor=%d after bundle failure, got %+v", wantFloor, state)
	}
}

func TestChaosCrashHelper(t *testing.T) {
	if os.Getenv("SW_TEST_CHAOS_CRASH") != "1" {
		t.Skip("subprocess helper for TestChaosSIGKILLRecoveryPreservesFloorAndIgnoresPartialStage")
	}
	home := os.Getenv("SW_TEST_CHAOS_HOME")
	seedHex := os.Getenv("SW_TEST_CHAOS_SEED")
	principal := os.Getenv("SW_TEST_CHAOS_PRINCIPAL")
	sock := os.Getenv("SW_TEST_CHAOS_SOCKET")
	signer := testSignerFromSeed(t, seedHex, principal)

	mgr := newAntiRollbackManager(t, home, signer)
	mgr.HostOS, mgr.HostArch = "linux", "amd64"
	mgr.PrivilegedTargets = map[string]string{}
	mgr.DaemonSocket = sock
	mgr.ProbeDaemon = nil
	mgr.GiveWayDaemon = nil
	mgr.Source = datedDaemonSource{
		version:   "v1.1.0",
		channel:   ChannelStable,
		buildDate: "2026-12-10T00:00:00Z",
		signer:    signer,
	}
	mgr.Runner = &argRunner{
		checkStore: runner.Stdout(`{"readable":true,"opening":"existing"}`),
		versionOut: runner.Stdout(`{"product":"somewhere","command":"forged","version":"v1.1.0","commit":"abcdef"}`),
		hasVersion: true,
	}
	mgr.SwitchLink = func(target, link string) error {
		// Kill ourselves genuinely with SIGKILL mid-transition right after
		// stageAndCommitRelease and recordState(StateApplying) completed.
		_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
		return errors.New("unreachable after SIGKILL")
	}

	_, _ = mgr.InstallWithOptions(context.Background(), InstallOptions{Version: "v1.1.0", ApplyDaemon: true})
	t.Fatal("child updater should have been killed by SIGKILL")
}

func TestChaosSIGKILLRecoveryPreservesFloorAndIgnoresPartialStage(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	signer := newTestSigner(t, "release@example.com")
	seedHex := hex.EncodeToString(signer.priv.Seed())

	daemon := startFakeUnixDaemon(t, "dmn_host", "swd v0.9.0 000000", 1)
	daemon.setNextBuild("swd v1.0.0 abcdef")

	mgr := newAntiRollbackManager(t, home, signer)
	mgr.HostOS, mgr.HostArch = "linux", "amd64"
	mgr.PrivilegedTargets = map[string]string{}
	mgr.DaemonSocket = daemon.socket
	mgr.ProbeDaemon = nil
	mgr.GiveWayDaemon = nil
	mgr.Source = datedDaemonSource{version: "v1.0.0", channel: ChannelStable, buildDate: "2026-12-01T00:00:00Z", signer: signer}

	ar := &argRunner{
		checkStore: runner.Stdout(`{"readable":true,"opening":"existing"}`),
		versionOut: runner.Stdout(`{"product":"somewhere","command":"forged","version":"v1.0.0","commit":"abcdef"}`),
		hasVersion: true,
	}
	mgr.Runner = ar
	mgr.ReconcileSupervisor = func(context.Context, bool) (bool, error) { return false, nil }

	first, err := mgr.InstallWithOptions(context.Background(), InstallOptions{Version: "v1.0.0", ApplyDaemon: true})
	if err != nil {
		t.Fatalf("baseline install v1.0.0: %v", err)
	}
	baselineFloor := mustParseRFC3339(t, "2026-12-01T00:00:00Z").Unix()
	probesBeforeCrash, giveWaysBeforeCrash, epochBeforeCrash, buildBeforeCrash := daemon.stats()
	if probesBeforeCrash == 0 || giveWaysBeforeCrash != 1 || epochBeforeCrash != 2 || buildBeforeCrash != "swd v1.0.0 abcdef" {
		t.Fatalf("unexpected daemon state after baseline install: probes=%d giveWays=%d epoch=%d build=%q", probesBeforeCrash, giveWaysBeforeCrash, epochBeforeCrash, buildBeforeCrash)
	}

	// Spawn a real child updater process that runs InstallWithOptions against the real
	// Unix socket daemon and kills itself with SIGKILL inside SwitchLink right after
	// recordState(StateApplying).
	cmd := exec.Command(os.Args[0], "-test.run=^TestChaosCrashHelper$")
	cmd.Env = append(os.Environ(),
		"SW_TEST_CHAOS_CRASH=1",
		"SW_TEST_CHAOS_HOME="+home,
		"SW_TEST_CHAOS_SEED="+seedHex,
		"SW_TEST_CHAOS_PRINCIPAL="+signer.principal,
		"SW_TEST_CHAOS_SOCKET="+daemon.socket,
	)
	runErr := cmd.Run()
	if runErr == nil {
		t.Fatal("expected child updater to terminate via SIGKILL")
	}
	var exitErr *exec.ExitError
	if !errors.As(runErr, &exitErr) {
		t.Fatalf("expected *exec.ExitError, got %T: %v", runErr, runErr)
	}
	ws, ok := exitErr.Sys().(syscall.WaitStatus)
	if !ok || !ws.Signaled() || ws.Signal() != syscall.SIGKILL {
		t.Fatalf("expected child killed by SIGKILL, got %v (wait status=%v)", runErr, ws)
	}

	// Verify the killed child probed the real Unix socket without issuing give-way,
	// and left state="applying" with preserved floor and valid JSON files.
	probesAfterCrash, giveWaysAfterCrash, epochAfterCrash, buildAfterCrash := daemon.stats()
	if probesAfterCrash <= probesBeforeCrash || giveWaysAfterCrash != giveWaysBeforeCrash || epochAfterCrash != epochBeforeCrash || buildAfterCrash != "swd v1.0.0 abcdef" {
		t.Fatalf("unexpected daemon state after SIGKILL: probes=%d (before %d) giveWays=%d epoch=%d build=%q", probesAfterCrash, probesBeforeCrash, giveWaysAfterCrash, epochAfterCrash, buildAfterCrash)
	}
	assertValidJSONIfPresent(t, mgr.updateStatePath())
	assertValidJSONIfPresent(t, mgr.stagedPath())
	var midState UpdateState
	readJSONFile(t, mgr.updateStatePath(), &midState)
	if midState.State != StateApplying || midState.AvailableVersion != "v1.1.0" {
		t.Fatalf("expected killed child to leave state=applying for v1.1.0, got %+v", midState)
	}
	if midState.MinReleaseEpoch[ChannelStable] != baselineFloor {
		t.Fatalf("expected killed child to preserve baseline floor %d, got %+v", baselineFloor, midState)
	}
	assertLink(t, currentLink(mgr.installRoot()), first.ReleaseDir)

	// Attempting a downgrade after SIGKILL must STILL be blocked by the preserved floor.
	mgr.Source = datedDaemonSource{version: "v0.9.0", channel: ChannelStable, buildDate: "2026-11-15T00:00:00Z", signer: signer}
	_, err = mgr.InstallWithOptions(context.Background(), InstallOptions{Version: "v0.9.0", ApplyDaemon: true})
	assertCLIErrorCode(t, err, reasonRollbackBlocked)

	// Upgrading to v1.2.0 converges cleanly with real Unix-socket give-way, health probe,
	// and updated floor.
	mgr.Source = datedDaemonSource{version: "v1.2.0", channel: ChannelStable, buildDate: "2026-12-20T00:00:00Z", signer: signer}
	ar.setVersion(runner.Stdout(`{"product":"somewhere","command":"forged","version":"v1.2.0","commit":"abcdef"}`))
	daemon.setNextBuild("swd v1.2.0 abcdef")

	next, err := mgr.InstallWithOptions(context.Background(), InstallOptions{Version: "v1.2.0", ApplyDaemon: true})
	if err != nil {
		t.Fatalf("recovery upgrade failed: %v", err)
	}
	assertLink(t, currentLink(mgr.installRoot()), next.ReleaseDir)
	assertNoFile(t, mgr.stagedPath())

	probed, err := mgr.probeDaemon(context.Background())
	if err != nil || probed == nil || probed.Build != "swd v1.2.0 abcdef" || probed.Epoch != 3 || probed.Serving != 3 {
		t.Fatalf("expected healthy daemon v1.2.0 (epoch=3) over Unix socket after recovery, got daemon=%+v err=%v", probed, err)
	}
	probesAfterRecovery, giveWaysAfterRecovery, epochAfterRecovery, buildAfterRecovery := daemon.stats()
	if probesAfterRecovery <= probesAfterCrash || giveWaysAfterRecovery != 2 || epochAfterRecovery != 3 || buildAfterRecovery != "swd v1.2.0 abcdef" {
		t.Fatalf("unexpected daemon transition after recovery: probes=%d giveWays=%d epoch=%d build=%q", probesAfterRecovery, giveWaysAfterRecovery, epochAfterRecovery, buildAfterRecovery)
	}
	var state UpdateState
	readJSONFile(t, mgr.updateStatePath(), &state)
	wantFloor := mustParseRFC3339(t, "2026-12-20T00:00:00Z").Unix()
	if state.State != StateCurrent || state.MinReleaseEpoch[ChannelStable] != wantFloor {
		t.Fatalf("unexpected state after SIGKILL recovery: %+v", state)
	}
	assertValidJSONIfPresent(t, mgr.updateStatePath())
}
