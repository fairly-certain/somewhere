package updater

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

// drainRunner answers forged --check-store as an Operation-pinned store for its first
// pinned calls (every call when always is set), and forged --version with version.
type drainRunner struct {
	mu      sync.Mutex
	pinned  int
	always  bool
	checks  int
	version string
	onCheck func(n int)
}

func (r *drainRunner) Run(_ context.Context, cmd runner.Command) (runner.Result, error) {
	for _, arg := range cmd.Args {
		switch arg {
		case "--check-store":
			r.mu.Lock()
			r.checks++
			n, blocked, observe := r.checks, r.always || r.checks <= r.pinned, r.onCheck
			r.mu.Unlock()
			if observe != nil {
				observe(n)
			}
			if blocked {
				return runner.Result{Stderr: []byte("forged: stale-generation (SW_GENERATION_PINNED): op_01abc pins workflow.v1"), ExitCode: 1}, errors.New("exit status 1")
			}
			return runner.Result{Stdout: []byte(`{"readable":true,"opening":"existing"}`)}, nil
		case "--version":
			r.mu.Lock()
			defer r.mu.Unlock()
			return runner.Result{Stdout: []byte(`{"product":"somewhere","command":"forged","version":"` + r.version + `","commit":"abcdef"}`)}, nil
		}
	}
	return runner.Result{}, nil
}

func (*drainRunner) Replace(runner.Command) error { return nil }

func (r *drainRunner) setVersion(v string) {
	r.mu.Lock()
	r.version = v
	r.mu.Unlock()
}

func (r *drainRunner) checkCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.checks
}

type stageFixture struct {
	mgr    *Manager
	signer testSigner
	first  Result
	run    *drainRunner
}

// newStageFixture installs v1.0.0 on a Linux host, leaves swd.db behind and points the
// manager at a drainRunner, so the next install runs the staged forged's --check-store.
func newStageFixture(t *testing.T) *stageFixture {
	t.Helper()
	signer := newTestSigner(t, "release@example.com")
	roots, src := fullManifestSource(t, "v1.0.0", signer)
	mgr := fixtureManager(t.TempDir(), "v1.0.0")
	mgr.HostOS, mgr.HostArch = "linux", "amd64"
	mgr.Source, mgr.TrustRoots = src, roots
	mgr.Clock = &steppingClock{now: time.Date(2026, 11, 25, 21, 0, 0, 0, time.UTC), step: 2 * time.Second}
	mgr.PrivilegedTargets = map[string]string{}
	mgr.ProbeDaemon = func(context.Context, string) (*DaemonRunning, error) { return nil, errors.New("no daemon") }
	first, err := mgr.Install(context.Background(), "v1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(mgr.storePath()), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mgr.storePath(), []byte("forged-store"), 0o600); err != nil {
		t.Fatal(err)
	}
	run := &drainRunner{version: "v1.1.0"}
	mgr.Runner = run
	_, mgr.Source = fullManifestSource(t, "v1.1.0", signer)
	return &stageFixture{mgr: mgr, signer: signer, first: first, run: run}
}

func readJSONFile(t *testing.T, path string, into any) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	if err := json.Unmarshal(raw, into); err != nil {
		t.Fatalf("%s: %v\n%s", path, err, raw)
	}
}

func assertNoFile(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("%s should not exist: %v", path, err)
	}
}

func countEvidence(t *testing.T, home, kind string) int {
	t.Helper()
	raw, err := os.ReadFile(UpgradeEvidencePath(home))
	if errors.Is(err, os.ErrNotExist) {
		return 0
	}
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, line := range nonEmptyTestLines(string(raw)) {
		var packet UpgradeEvidence
		if json.Unmarshal([]byte(line), &packet) == nil && packet.Kind == kind {
			n++
		}
	}
	return n
}

func TestStageOnlyCommitsTheReleaseWithoutFlippingCurrent(t *testing.T) {
	t.Parallel()
	f := newStageFixture(t)
	result, err := f.mgr.InstallWithOptions(context.Background(), InstallOptions{Version: "v1.1.0", StageOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	if !result.Staged || result.Deferred || result.Version != "v1.1.0" || result.ReleaseDir == "" {
		t.Fatalf("%+v", result)
	}
	assertLink(t, currentLink(f.mgr.installRoot()), f.first.ReleaseDir)
	var staged StagedRelease
	readJSONFile(t, f.mgr.stagedPath(), &staged)
	if staged.Version != "v1.1.0" || staged.Path != result.ReleaseDir || staged.ManifestDigest != result.ManifestDigest || !strings.HasPrefix(staged.ManifestDigest, "sha256:") ||
		!strings.HasSuffix(staged.Path, "-"+strings.TrimPrefix(staged.ManifestDigest, "sha256:")[:12]) {
		t.Fatalf("staged.json = %+v", staged)
	}
	var state UpdateState
	readJSONFile(t, f.mgr.updateStatePath(), &state)
	if state.State != StateStaged || state.AvailableVersion != "v1.1.0" {
		t.Fatalf("update-state.json = %+v", state)
	}
	if got := f.run.checkCount(); got != 0 {
		t.Fatalf("--stage-only ran the store check %d times", got)
	}
	// The staged release applies later without being downloaded again.
	applied, err := f.mgr.InstallWithOptions(context.Background(), InstallOptions{Version: "v1.1.0"})
	if err != nil || applied.Staged || applied.ReleaseDir != result.ReleaseDir {
		t.Fatalf("%+v %v", applied, err)
	}
	assertLink(t, currentLink(f.mgr.installRoot()), result.ReleaseDir)
	hostDir := filepath.Join(result.ReleaseDir, "linux-amd64")
	bundle := filepath.Join(hostDir, "bundles", "sw-kind-docker")
	var install struct {
		Executable string `json:"executable"`
		SHA256     string `json:"executable_sha256"`
		Trust      string `json:"trust"`
	}
	readJSONFile(t, filepath.Join(bundle, "install.json"), &install)
	want, _, err := fileSHA256AndSize(filepath.Join(hostDir, "sw-kind-docker"))
	if err != nil || install.Executable != "sw-kind-docker" || install.Trust != "trusted" || install.SHA256 != want {
		t.Fatalf("installed Docker bundle %+v, want signed executable digest %q: %v", install, want, err)
	}
	assertNoFile(t, f.mgr.stagedPath())
	var doneState UpdateState
	readJSONFile(t, f.mgr.updateStatePath(), &doneState)
	if doneState.State != StateCurrent || doneState.MinReleaseEpoch[ChannelStable] <= 0 {
		t.Fatalf("update-state.json after activation = %+v", doneState)
	}
}

func TestIfIdleDefersAnApplyWhileTheHostIsBusyAndAppliesWhenIdle(t *testing.T) {
	t.Parallel()
	f := newStageFixture(t)
	busy := true
	f.mgr.Idle = func(context.Context) (bool, string, error) {
		if busy {
			return true, "a VPN sign-in is waiting for a code", nil
		}
		return false, "", nil
	}
	deferred, err := f.mgr.InstallWithOptions(context.Background(), InstallOptions{Version: "v1.1.0", IfIdle: true})
	if err != nil {
		t.Fatal(err)
	}
	if !deferred.Deferred || !deferred.Staged || deferred.DeferReason != "a VPN sign-in is waiting for a code" {
		t.Fatalf("%+v", deferred)
	}
	assertLink(t, currentLink(f.mgr.installRoot()), f.first.ReleaseDir)
	var staged StagedRelease
	readJSONFile(t, f.mgr.stagedPath(), &staged)
	if staged.Path != deferred.ReleaseDir {
		t.Fatalf("staged.json = %+v", staged)
	}

	busy = false
	applied, err := f.mgr.InstallWithOptions(context.Background(), InstallOptions{Version: "v1.1.0", IfIdle: true})
	if err != nil || applied.Deferred || applied.Staged {
		t.Fatalf("%+v %v", applied, err)
	}
	assertLink(t, currentLink(f.mgr.installRoot()), applied.ReleaseDir)

	// A checker that cannot tell is an error, never a silent apply.
	f.mgr.Idle = func(context.Context) (bool, string, error) { return false, "", errors.New("probe failed") }
	if _, err := f.mgr.InstallWithOptions(context.Background(), InstallOptions{Version: "v1.1.0", IfIdle: true}); err == nil || !strings.Contains(err.Error(), "SW_UPDATE_IDLE_CHECK_FAILED") {
		t.Fatalf("%v", err)
	}
}

func TestWaitForDrainAutoResumesTheUpdateOnceOperationsSettle(t *testing.T) {
	t.Parallel()
	f := newStageFixture(t)
	f.run.pinned = 3
	var observed UpdateState
	var observedStaged StagedRelease
	f.run.onCheck = func(n int) {
		if n == 2 {
			readJSONFile(t, f.mgr.updateStatePath(), &observed)
			readJSONFile(t, f.mgr.stagedPath(), &observedStaged)
		}
	}
	result, err := f.mgr.InstallWithOptions(context.Background(), InstallOptions{Version: "v1.1.0", WaitForDrain: true})
	if err != nil {
		t.Fatal(err)
	}
	if !result.WaitedForDrain || result.Staged || result.Version != "v1.1.0" {
		t.Fatalf("%+v", result)
	}
	if observed.State != StateWaitingForDrain || len(observed.PinnedOperations) != 1 || observed.PinnedOperations[0] != "op_01abc" || observed.AvailableVersion != "v1.1.0" {
		t.Fatalf("update-state.json while waiting = %+v", observed)
	}
	if observedStaged.Version != "v1.1.0" {
		t.Fatalf("staged.json while waiting = %+v", observedStaged)
	}
	if got := f.run.checkCount(); got != 4 {
		t.Fatalf("store checked %d times, want 4", got)
	}
	if got := countEvidence(t, f.mgr.HomeDir, EvidenceKindPinned); got != 1 {
		t.Fatalf("host.upgrade.blocked_pinned emitted %d times, want once", got)
	}
	assertLink(t, currentLink(f.mgr.installRoot()), result.ReleaseDir)
	assertNoFile(t, f.mgr.stagedPath())
	var doneState UpdateState
	readJSONFile(t, f.mgr.updateStatePath(), &doneState)
	if doneState.State != StateCurrent || doneState.MinReleaseEpoch[ChannelStable] <= 0 {
		t.Fatalf("update-state.json after drain apply = %+v", doneState)
	}
}

func TestWaitForDrainTimesOutLeavingTheReleaseStaged(t *testing.T) {
	t.Parallel()
	f := newStageFixture(t)
	f.run.always = true
	_, err := f.mgr.InstallWithOptions(context.Background(), InstallOptions{Version: "v1.1.0", WaitForDrain: true})
	if err == nil || !strings.Contains(err.Error(), "SW_UPDATE_DRAIN_TIMEOUT") {
		t.Fatalf("%v", err)
	}
	// The default 5 minute timeout at the default 2 second poll: 150 polls and the first check.
	if got := f.run.checkCount(); got != 151 {
		t.Fatalf("store checked %d times, want 151", got)
	}
	assertLink(t, currentLink(f.mgr.installRoot()), f.first.ReleaseDir)
	var state UpdateState
	readJSONFile(t, f.mgr.updateStatePath(), &state)
	if state.State != StateError || state.Error == nil || state.Error.Reason != "SW_UPDATE_DRAIN_TIMEOUT" || len(state.PinnedOperations) != 1 {
		t.Fatalf("update-state.json = %+v", state)
	}
	var staged StagedRelease
	readJSONFile(t, f.mgr.stagedPath(), &staged)
	if staged.Version != "v1.1.0" {
		t.Fatalf("staged.json = %+v", staged)
	}
	if got := countEvidence(t, f.mgr.HomeDir, EvidenceKindPinned); got != 1 {
		t.Fatalf("evidence emitted %d times", got)
	}

	// Without --wait-for-drain a pinned store fails at once, as before.
	f.mgr.Clock = &steppingClock{now: time.Date(2026, 11, 25, 22, 0, 0, 0, time.UTC), step: time.Second}
	before := f.run.checkCount()
	if _, err := f.mgr.InstallWithOptions(context.Background(), InstallOptions{Version: "v1.1.0"}); err == nil || !strings.Contains(err.Error(), "SW_DAEMON_BUILD_PINNED") {
		t.Fatalf("%v", err)
	}
	if got := f.run.checkCount() - before; got != 1 {
		t.Fatalf("a refusal without --wait-for-drain polled %d times", got)
	}
}

func TestWaitForDrainThenHealthGateFailureRollsBack(t *testing.T) {
	t.Parallel()
	signer := newTestSigner(t, "release@example.com")
	roots, src1 := fullManifestSource(t, "v1.0.0", signer)
	mgr := fixtureManager(t.TempDir(), "v1.0.0")
	mgr.HostOS, mgr.HostArch = "linux", "amd64"
	mgr.Source, mgr.TrustRoots = src1, roots
	mgr.Clock = &steppingClock{now: time.Date(2026, 11, 25, 21, 0, 0, 0, time.UTC), step: 2 * time.Second}
	mgr.PrivilegedTargets = map[string]string{}

	var mu sync.Mutex
	build, epoch, alive, crash := "swd v0.9.0 000000", int64(10), true, false
	run := &drainRunner{version: "v1.0.0"}
	mgr.Runner = run
	mgr.ReconcileSupervisor = func(context.Context, bool) (bool, error) { return false, nil }
	mgr.ProbeDaemon = func(context.Context, string) (*DaemonRunning, error) {
		mu.Lock()
		defer mu.Unlock()
		if !alive {
			return nil, errors.New("connection refused")
		}
		return &DaemonRunning{Daemon: "dmn_host", Build: build, Epoch: epoch, Serving: epoch, API: kernel.APIRange{Min: 8, Max: 8}}, nil
	}
	mgr.GiveWayDaemon = func(context.Context, string, string) error {
		mu.Lock()
		defer mu.Unlock()
		if crash {
			alive = false
			return nil
		}
		epoch++
		build, alive = "swd v1.0.0 abcdef", true
		return nil
	}
	mgr.StopDaemon = func(context.Context) error { return nil }
	mgr.StartPreviousDaemon = func(context.Context) error {
		mu.Lock()
		defer mu.Unlock()
		epoch++
		build, alive = "swd v1.0.0 abcdef", true
		return nil
	}
	first, err := mgr.InstallWithOptions(context.Background(), InstallOptions{Version: "v1.0.0", ApplyDaemon: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(mgr.storePath()), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mgr.storePath(), []byte("forged-store"), 0o600); err != nil {
		t.Fatal(err)
	}

	_, mgr.Source = fullManifestSource(t, "v1.1.0", signer)
	run.setVersion("v1.1.0")
	run.pinned = 2
	mu.Lock()
	crash = true
	mu.Unlock()
	_, err = mgr.InstallWithOptions(context.Background(), InstallOptions{Version: "v1.1.0", ApplyDaemon: true, WaitForDrain: true})
	if err == nil || !strings.Contains(err.Error(), "SW_UPDATE_HEALTH_GATE_FAILED") {
		t.Fatalf("%v", err)
	}
	if got := run.checkCount(); got != 3 {
		t.Fatalf("store checked %d times, want 3 (two pinned, then clear)", got)
	}
	assertLink(t, currentLink(mgr.installRoot()), first.ReleaseDir)
	var state UpdateState
	readJSONFile(t, mgr.updateStatePath(), &state)
	if state.State != StateRolledBack || state.Error == nil || state.Error.Reason != "SW_UPDATE_HEALTH_GATE_FAILED" {
		t.Fatalf("update-state.json = %+v", state)
	}
	var staged StagedRelease
	readJSONFile(t, mgr.stagedPath(), &staged)
	if staged.Version != "v1.1.0" {
		t.Fatalf("a rolled-back release stays staged: %+v", staged)
	}
	if got := countEvidence(t, mgr.HomeDir, EvidenceKindRolled); got != 1 {
		t.Fatalf("rollback evidence emitted %d times", got)
	}
}

// machinedPayload is what the fixture release ships as sw-machined on linux-amd64.
const machinedPayload = "linux-amd64:sw-machined"

func TestPrivilegedHelperIsHashGatedAndFinalizedFromTheCurrentRelease(t *testing.T) {
	t.Parallel()
	f := newStageFixture(t)
	target := filepath.Join(t.TempDir(), "sbin", "sw-machined")
	f.mgr.PrivilegedTargets = map[string]string{"sw-machined": target}
	var reloaded []string
	f.mgr.ReloadPrivileged = func(_ context.Context, name string) error { reloaded = append(reloaded, name); return nil }

	// A host that never installed the helper is skipped silently.
	staged, err := f.mgr.InstallWithOptions(context.Background(), InstallOptions{Version: "v1.1.0", StageOnly: true})
	if err != nil || staged.PendingPrivileged || staged.PrivilegedHint != "" {
		t.Fatalf("%+v %v", staged, err)
	}
	assertNoFile(t, f.mgr.pendingPrivilegedPath())

	// An unchanged helper is skipped silently too.
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte(machinedPayload), 0o755); err != nil {
		t.Fatal(err)
	}
	same, err := f.mgr.InstallWithOptions(context.Background(), InstallOptions{Version: "v1.1.0", StageOnly: true})
	if err != nil || same.PendingPrivileged {
		t.Fatalf("%+v %v", same, err)
	}
	assertNoFile(t, f.mgr.pendingPrivilegedPath())

	// A changed helper is recorded and reported, and finalize refuses while its release is
	// only staged.
	if err := os.WriteFile(target, []byte("old sw-machined"), 0o755); err != nil {
		t.Fatal(err)
	}
	pending, err := f.mgr.InstallWithOptions(context.Background(), InstallOptions{Version: "v1.1.0", StageOnly: true})
	if err != nil || !pending.PendingPrivileged || pending.PrivilegedHint != "sudo somewhere update finalize-privileged" {
		t.Fatalf("%+v %v", pending, err)
	}
	var record PendingPrivileged
	readJSONFile(t, f.mgr.pendingPrivilegedPath(), &record)
	if len(record.Components) != 1 || record.Components[0].Name != "sw-machined" || record.Components[0].Target != target ||
		record.Components[0].StagedSHA256 != sha256BytesHex([]byte(machinedPayload)) || record.Components[0].InstalledSHA256 != sha256BytesHex([]byte("old sw-machined")) {
		t.Fatalf("pending-privileged.json = %+v", record)
	}
	if _, err := f.mgr.FinalizePrivileged(context.Background()); err == nil || !strings.Contains(err.Error(), "SW_UPDATE_PRIVILEGED_STALE") {
		t.Fatalf("finalize of a merely staged release: %v", err)
	}
	if got, _ := os.ReadFile(target); string(got) != "old sw-machined" {
		t.Fatalf("a refused finalize changed the helper: %q", got)
	}

	// Applying makes the release current; a staged binary that no longer matches
	// current/release-manifest.json is refused and installs nothing.
	applied, err := f.mgr.InstallWithOptions(context.Background(), InstallOptions{Version: "v1.1.0"})
	if err != nil || !applied.PendingPrivileged {
		t.Fatalf("%+v %v", applied, err)
	}
	stagedBinary := filepath.Join(applied.ReleaseDir, "linux-amd64", "sw-machined")
	if err := os.WriteFile(stagedBinary, []byte("tampered after staging"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := f.mgr.FinalizePrivileged(context.Background()); err == nil || !strings.Contains(err.Error(), "SW_UPDATE_CHECKSUM_MISMATCH") {
		t.Fatalf("tampered helper: %v", err)
	}
	if got, _ := os.ReadFile(target); string(got) != "old sw-machined" || len(reloaded) != 0 {
		t.Fatalf("a refused finalize changed the helper or reloaded it: %q %v", got, reloaded)
	}
	if err := os.WriteFile(stagedBinary, []byte(machinedPayload), 0o755); err != nil {
		t.Fatal(err)
	}

	done, err := f.mgr.FinalizePrivileged(context.Background())
	if err != nil || done.Version != "v1.1.0" {
		t.Fatalf("%+v %v", done, err)
	}
	if got, _ := os.ReadFile(target); string(got) != machinedPayload {
		t.Fatalf("helper = %q", got)
	}
	if info, err := os.Stat(target); err != nil || info.Mode().Perm() != 0o755 {
		t.Fatalf("helper mode: %v %v", info, err)
	}
	if len(reloaded) != 1 || reloaded[0] != "sw-machined" {
		t.Fatalf("reloaded %v", reloaded)
	}
	assertNoFile(t, f.mgr.pendingPrivilegedPath())
	if _, err := f.mgr.FinalizePrivileged(context.Background()); err == nil || !strings.Contains(err.Error(), "SW_UPDATE_PRIVILEGED_NONE") {
		t.Fatalf("second finalize: %v", err)
	}
}

func TestJustCopiedDockerProviderRetriesOnlyBusyExecutable(t *testing.T) {
	t.Parallel()
	run := &runner.Fake{Responses: []runner.FakeResult{{Err: syscall.ETXTBSY}, {Err: syscall.EACCES}}}
	err := runDockerManifest(context.Background(), run, "provider", "stage")
	if !errors.Is(err, syscall.EACCES) || len(run.Calls) != 2 {
		t.Fatalf("manifest generator ran %d times, returned %v", len(run.Calls), err)
	}
}
