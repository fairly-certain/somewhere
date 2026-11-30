package machined

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/assets"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/runtime/internal/baseinputs"
	"github.com/fairly-certain/somewhere/runtime/internal/basework"
	"github.com/fairly-certain/somewhere/runtime/internal/repository"
)

// Native storage/VMs, the pinned executable and guest SQL remain declared
// components. Inputs are real local Git captures and authoritative approvals.
type publicDataHostDouble struct {
	*publicBuildHostDouble
	dataReply func(context.Context, LaunchAttempt, net.Conn)
}

func (h *publicDataHostDouble) ReviewPublicData(_ context.Context, a basework.DataApproval, sha string) (basework.DataReview, error) {
	return baseinputs.InspectPublicDataInputs(a, sha)
}
func (*publicDataHostDouble) CheckPublicDataProcess() error { return nil }
func (h *publicDataHostDouble) OpenControl(ctx context.Context, a LaunchAttempt) (net.Conn, error) {
	h.opens++
	client, peer := net.Pipe()
	go h.dataReply(ctx, a, peer)
	return client, nil
}

var publicDataCatalog sync.Mutex

func publicDataFixture(t *testing.T) (*Registry, BuilderStorage, *publicDataHostDouble, PublicBuild, baseinputs.PreparedData, string) {
	t.Helper()
	// This fixture exercises legacy embedded recipe verification at capture
	// and during later data reviews. Keep its temporary catalogue for this
	// test only, serialising the fixtures which use the shared embed hook.
	publicDataCatalog.Lock()
	catalogBefore := assets.RepositoryManifest
	assets.RepositoryManifest = []byte("backends/api fixture/api api\n")
	t.Cleanup(func() {
		assets.RepositoryManifest = catalogBefore
		publicDataCatalog.Unlock()
	})
	r, b, h, _, directory := publicBuildFixture(t, ReusableBuilderProfile)
	workspace := t.TempDir()
	source, seed := filepath.Join(workspace, "sources"), filepath.Join(workspace, "seed")
	git := func(dir string, args ...string) {
		t.Helper()
		command := exec.CommandContext(t.Context(), "git", append([]string{"-c", "core.hooksPath=/dev/null", "-C", dir}, args...)...)
		command.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0")
		if out, err := command.CombinedOutput(); err != nil {
			t.Fatalf("private Git source failed: %v %s", err, out)
		}
	}
	if err := os.Mkdir(seed, 0o700); err != nil {
		t.Fatal(err)
	}
	git(seed, "init", "--template=", "--initial-branch=master")
	git(seed, "config", "user.name", "Fixture")
	git(seed, "config", "user.email", "fixture@example.test")
	if err := os.WriteFile(filepath.Join(seed, "README"), []byte("public default input\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	git(seed, "add", "README")
	git(seed, "commit", "-qm", "public input")
	catalog, err := repository.EmbeddedManifest()
	if err != nil {
		t.Fatal(err)
	}
	const base = "ssh://git@git.example.test:2222"
	for _, entry := range catalog.Entries() {
		destination := filepath.Join(source, entry.Path)
		if err := os.MkdirAll(filepath.Dir(destination), 0o700); err != nil {
			t.Fatal(err)
		}
		git(workspace, "clone", "--bare", "--no-hardlinks", seed, destination)
		git(destination, "remote", "set-url", "origin", base+"/"+entry.GitLabPath+".git")
	}
	inputDir, planDir := filepath.Join(workspace, "inputs"), filepath.Join(workspace, "plan")
	captured, err := baseinputs.Capture(t.Context(), source, inputDir, base)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(config.Options{GlobalPath: os.DevNull, Guest: true, LookupEnv: func(string) (string, bool) { return "", false }})
	if err != nil {
		t.Fatal(err)
	}
	cfg.Toolchain.NodeDefault = "26"
	cfg.Toolchain.NodeExtra = []string{"14", "18", "22", "23"}
	cfg.Toolchain.PNPM = "12"
	cfg.Toolchain.Yarn = "4"
	target := h.review.Target
	request := baseinputs.BuildRequest{Target: baseinputs.BuildTarget{MachineID: target.MachineID, RootID: target.RootID, RootGUID: target.RootGUID, GuestUser: target.GuestUser, GuestMachineID: target.GuestMachineID, KernelRelease: target.KernelRelease, URLHost: target.URLHost, HostAlias: target.HostAlias}, Platform: target.Platform, CompanionSHA256: h.review.CompanionSHA256, GuestSettings: cfg.Guest().Applied(), Network: &baseinputs.BuildNetwork{Mode: "forward", SocksPort: 1080, RegistryAddress: "192.0.2.75"}}
	build, err := baseinputs.PrepareBuild(t.Context(), inputDir, captured.ManifestSHA256, planDir, request)
	if err != nil {
		t.Fatal(err)
	}
	inputs, err := baseinputs.PrepareBuildWork(t.Context(), inputDir, planDir, build.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	h.review, err = baseinputs.InspectBuildWork(inputs, request.CompanionSHA256)
	if err != nil {
		t.Fatal(err)
	}
	h.files = map[string][]byte{}
	for _, file := range h.review.Files {
		raw, err := os.ReadFile(filepath.Join(workspace, filepath.FromSlash(file.Name)))
		if err != nil {
			t.Fatal(err)
		}
		h.files[file.Name] = raw
	}
	versionsRaw, err := os.ReadFile("../baseinputs/testdata/build-versions.json")
	if err != nil {
		t.Fatal(err)
	}
	var versions map[string]string
	if err := json.Unmarshal(versionsRaw, &versions); err != nil {
		t.Fatal(err)
	}
	launches, err := r.Launches(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	boot := ""
	for _, a := range launches {
		if a.MachineID == b.Machine.ID && a.Stage == "running" {
			boot = a.Process.GuestBootID
		}
	}
	stamp := time.Now().UTC()
	sum := func(raw []byte) string { digest := sha256.Sum256(raw); return hex.EncodeToString(digest[:]) }
	declared := baseinputs.BuildResult{Schema: 1, PlanSHA256: build.SHA256, InputsSHA256: captured.ManifestSHA256, CompanionSHA256: request.CompanionSHA256, ConfigurationSHA256: sum(cfg.Guest().Document()), Target: request.Target, GuestBootID: boot, StartedAt: stamp, CompletedAt: stamp, Log: "/home/" + target.GuestUser + "/stack/.forge-base-inputs/build-component.log", Versions: versions, DatabasePolicy: "defer"}
	receipt, err := json.MarshalIndent(declared, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	receipt = append(receipt, '\n')
	h.receipt = &basework.Result{Schema: 1, InputsSHA256: inputs.SHA256, BuildSHA256: build.SHA256, ResultSHA256: sum(receipt), Receipt: receipt, GuestBootID: boot, StartedAt: stamp, CompletedAt: stamp}
	work, err := r.ReservePublicBuild(t.Context(), PublicBuildRequest{RequestID: strings.Repeat("1", 32), MachineID: b.Machine.ID, StorageLayoutID: b.LayoutID, Inputs: inputs}, b.ActorUID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.PinPublicBuild(t.Context(), work.ID, b.ActorUID); err != nil {
		t.Fatal(err)
	}
	for position, file := range work.Review.Files {
		if _, err := r.TransferPublicBuildFile(t.Context(), work.ID, position, io.NopCloser(bytes.NewReader(h.files[file.Name])), b.ActorUID); err != nil {
			t.Fatal(err)
		}
	}
	work, err = r.RunPublicBuild(t.Context(), work.ID, b.ActorUID)
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := baseinputs.PreparePublicData(t.Context(), filepath.Join(workspace, "data"), inputs, *work.Result)
	if err != nil {
		t.Fatal(err)
	}
	dataHost := &publicDataHostDouble{publicBuildHostDouble: h}
	dataHost.dataReply = func(_ context.Context, a LaunchAttempt, peer net.Conn) { publicBuildGuestReply(t, r, h, a, peer) }
	r.launcher = dataHost
	return r, b, dataHost, work, prepared, directory
}
