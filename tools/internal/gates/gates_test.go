package gates_test

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/tools/internal/gates"
	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/contract"
	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/kernel"
	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/wait"
)

// fakeConfig configures one fake instance holding two stopped machines.
const fakeConfig = `instances:
  - id: fake
    kind: fake
    configuration:
      resources:
        - {name: int-9313}
        - {name: int-9299}
`

// daemonID is the ID the daemon View's row names.
func daemonID(t *testing.T, h *gates.Harness) string {
	t.Helper()
	view := h.Daemon()
	if view.Rows == nil || len(*view.Rows) != 1 {
		t.Fatalf("the daemon View has rows %v", view.Rows)
	}
	key, _ := (*view.Rows)[0]["key"].(string)
	if !strings.HasPrefix(key, "dmn_") {
		t.Fatalf("the daemon row's key is %q", key)
	}
	return key
}

// schemaIn is the capability's input schema digest, from the harness's --print-registry.
func schemaIn(t *testing.T, h *gates.Harness, capability string) string {
	t.Helper()
	cmd := exec.Command(gates.Binary(t, "SOMEWHERE_SWD_HARNESS"), "--print-registry", "--config", h.Config) // #nosec G204 -- the gate target's build.
	cmd.Env = append(os.Environ(), "HOME="+h.Home)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("--print-registry: %v", err)
	}
	var registry struct {
		Rows []struct {
			Capability string `json:"capability"`
			SchemaIn   string `json:"schema_in"`
		} `json:"rows"`
	}
	if err := json.Unmarshal(out, &registry); err != nil {
		t.Fatalf("--print-registry: %v\n%s", err, out)
	}
	for _, row := range registry.Rows {
		if row.Capability == capability {
			return row.SchemaIn
		}
	}
	t.Fatalf("--print-registry lists no %s: %s", capability, out)
	return ""
}

// wake sends machine.start.v1 for machine under key and answers the status and the body.
func wake(t *testing.T, h *gates.Harness, authority, key, machine string) (int, []byte) {
	t.Helper()
	arguments := map[string]any{"machine": machine}
	digest, err := kernel.DigestOf(arguments)
	if err != nil {
		t.Fatal(err)
	}
	status, data, err := h.Do(http.MethodPost, "/v1/intents", map[string]any{
		"contract_version": contract.ContractVersionV9, "key": key, "capability": "machine.start.v1",
		"schema": schemaIn(t, h, "machine.start.v1"), "authority": authority,
		"arguments": arguments, "payload_digest": digest,
	})
	if err != nil {
		t.Fatal(err)
	}
	return status, data
}

// unsettled says whether an Operation in state has yet to settle.
func unsettled(state contract.OperationState) bool {
	switch state {
	case contract.OperationStateAccepted, contract.OperationStateRunning, contract.OperationStateWaiting, contract.OperationStateCompleting:
		return true
	case contract.OperationStateSucceeded, contract.OperationStateFailed, contract.OperationStateFaulted,
		contract.OperationStateCancelled, contract.OperationStateOutcomeUnknown:
		return false
	}
	return false
}

// settled polls the Operation until it settles and answers its state.
func settled(t *testing.T, h *gates.Harness, id string) string {
	t.Helper()
	var op contract.Operation
	if !wait.ForEvery(10*time.Second, 10*time.Millisecond, func() bool {
		op = operationByID(t, h, id)
		return !unsettled(op.State)
	}) {
		t.Fatalf("%s never settled", id)
	}
	return string(op.State)
}

func operationID(t *testing.T, data []byte) string {
	t.Helper()
	var op contract.Operation
	if err := json.Unmarshal(data, &op); err != nil {
		t.Fatalf("not an Operation: %v\n%s", err, data)
	}
	return op.ID
}

// sw daemon status, the Rust CLI's own command, names the Rust daemon's ID, epoch and build.
func TestForgeDaemonStatusNamesTheRustDaemon(t *testing.T) {
	h := gates.Start(t, gates.Options{Config: fakeConfig})
	daemon := daemonID(t, h)
	bin, err := cliBinary()
	if err != nil {
		t.Fatalf("build somewhere CLI: %v", err)
	}
	var out, errs bytes.Buffer
	if err := runSomewhere(t.Context(), bin, cliEnv(h.Home, h.Socket, "", ""), &out, &errs, "daemon", "status", "-o", "json"); err != nil {
		t.Fatalf("somewhere daemon status: %v\n%s", err, errs.String())
	}
	var status struct {
		Daemon string `json:"daemon"`
		Build  string `json:"build"`
		Epoch  int64  `json:"epoch"`
		Socket string `json:"socket"`
	}
	if err := json.Unmarshal(out.Bytes(), &status); err != nil {
		t.Fatalf("somewhere daemon status -o json: %v\n%s", err, out.String())
	}
	if status.Daemon != daemon || status.Epoch != 1 || !strings.HasPrefix(status.Build, "swd ") {
		t.Fatalf("somewhere daemon status read %+v", status)
	}
}

// What only a build without the harness feature does, judged on the optimised forged, built
// with the gates profile day to day and the shipped dist profile under
// SOMEWHERE_HARNESS_PROFILE=dist, which the subtest names: it is stripped, as both profiles are;
// its version JSON; and a registry with no machine capability where no provider instance is
// configured. The accounts family needs no
// instance, so its six capabilities register on its own adapter (R2 commit 12), the QA
// family's on its three source adapters (R2 commit 13), the federation's on its own (R2
// commit 17), and the compute family's on its own adapter (R2 commit 20).
func TestForgedRustOptimisedBinaryReportsItsBuildAndRegistry(t *testing.T) {
	optimised, profile := gates.OptimisedForged(t)
	t.Run("the "+profile+" forged", func(t *testing.T) { optimisedBinaryReportsItsBuildAndRegistry(t, optimised, profile) })
}

func optimisedBinaryReportsItsBuildAndRegistry(t *testing.T, forged, profile string) {
	t.Helper()
	if profile != "dev" {
		gates.Stripped(t, forged)
	}
	out, err := exec.Command(forged, "--version").Output() // #nosec G204 -- the gate target's build.
	if err != nil {
		t.Fatal(err)
	}
	var version map[string]string
	if err := json.Unmarshal(out, &version); err != nil {
		t.Fatalf("--version: %v\n%s", err, out)
	}
	if version["command"] != "swd" || version["implementation"] != "rust" || version["activation"] == "" {
		t.Fatalf("--version printed %v", version)
	}
	cmd := exec.Command(forged, "--print-registry") // #nosec G204 -- the gate target's build.
	cmd.Env = append(os.Environ(), "HOME="+t.TempDir())
	out, err = cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	// With no instance configured, the kernel's own save of an always reply's approval is
	// registered over the saved approvals file beside forge.yaml, the kernel's grant of a
	// delegation, which every registry holds (R2 commit 15), the daemon's own readiness
	// checklist, which forged runs itself, and the accounts and work VPN families on their
	// adapters; no capability runs on a provider instance.
	var registry struct {
		Rows []struct {
			Capability string `json:"capability"`
			Instance   string `json:"instance"`
		} `json:"rows"`
	}
	if err := json.Unmarshal(out, &registry); err != nil {
		t.Fatalf("--print-registry: %v\n%s", err, out)
	}
	byInstance := map[string][]string{}
	for _, row := range registry.Rows {
		byInstance[row.Instance] = append(byInstance[row.Instance], row.Capability)
	}
	accounts := []string{
		"accounts.observe.v1", "accounts.set.v1", "aws.login.v1", "aws.session.observe.v1",
		"aws.sync.v1", "gcloud.login.v1", "secrets.check.v1", "secrets.sync.v1",
	}
	slices.Sort(byInstance["accounts"])
	// The Multi-VPN and Split-Tunnel Gateway family on its adapter.
	vpn := []string{
		"vpn.gateway.reconcile.v1", "vpn.gateway.verify.v1", "vpn.observe.v1",
		"vpn.packs.observe.v1",
		"vpn.profile.connect.v1", "vpn.profile.delete.v1", "vpn.profile.disconnect.v1", "vpn.profile.log.v1",
		"vpn.profile.switch-default.v1", "vpn.profile.upsert.v1", "vpn.profiles.discover.v1", "vpn.profiles.observe.v1",
	}
	slices.Sort(byInstance["vpn"])
	// Instance-free host, VPN, pipelines, compute, federation, access and pool adapters
	// registered without any provider instance configured.
	wantAdapters := map[string][]string{
		"access":         {"access.grant.v1", "access.observe.v1", "access.revoke.v1"},
		"accounts":       accounts,
		"apple-proxy":    {"machine.proxy.install.v1", "machine.proxy.poll.v1", "machine.proxy.status.v1", "machine.proxy.uninstall.v1"},
		"claims":         {"claims.assert.v1", "claims.retract.v1"},
		"compute":        {"artifacts.materialize.v1", "artifacts.publish.v1", "artifacts.retire.v1", "compute.advise.v1", "offload.capture-artifacts.v1", "offload.cleanup.v1", "offload.run.v1", "placement.apply.v1", "placement.plan.v1", "placement.release.v1", "providers.observe.v1"},
		"federation":     {"kernel.daemon.enroll.v1", "kernel.daemon.quarantine.v1", "kernel.daemon.revoke.v1", "kernel.delegation.proxy.v1"},
		"swd":            {"bundle.sync.v1", "fleet.converge.v1", "host.contexts.observe.v1", "host.upgrade.v1", "kernel.module.upgrade.v1", "readiness.check.daemon.v1", "release.quarantine.v1", "updates.check.v1", "updates.client.register.v1", "updates.client.reload.v1", "updates.decision.snooze.v1", "updates.gc.v1"},
		"gitlab-mirrors": {"gitlab.mirror.refresh.v1", "mirror.serve.v1"},
		"host-artifacts": {"artifacts.fetch.v1", "artifacts.serve.v1", "artifacts.status.v1"},
		"host-bases":     {"machine.base.history.v1", "machine.base.select.v1", "machine.base.status.v1"},
		"host-gateway":   {"gateway.start.v1", "gateway.status.v1", "gateway.stop.v1"},
		"host-setup":     {"host.setup.apply.v1", "host.setup.check.v1"},
		"hostdir":        {"guest.upgrade.v1", "inventory.observe.v1", "inventory.poll.v1", "machine.adopt.v1", "machine.detach.v1", "machine.enroll.v1", "machine.exec.v1", "machine.forward.v1", "machine.reap.v1", "machine.recipe.run.v1", "machine.resize.v1", "machine.service.ensure.v1", "machine.service.inspect.v1", "machine.service.ready.v1", "machine.service.stop.v1", "machine.transfer.plan.v1", "machine.transfer.resume.v1", "machine.transfer.v1", "machine.url.v1", "workspace.capsule.v1", "workspace.eval.v1", "workspace.git.observe.v1", "workspace.git.poll.v1", "workspace.list.v1", "workspace.outline.v1", "workspace.patch.v1", "workspace.read.v1", "workspace.revert.v1", "workspace.run.v1", "workspace.search.v1", "workspace.sync.plan.v1", "workspace.sync.v1"},
		"ingress":        {"ingress.attach.v1", "ingress.bind.v1", "ingress.bindings.observe.v1", "ingress.bindings.sweep.v1", "ingress.detach.v1", "ingress.fork-share.undo.v1", "ingress.fork-share.v1", "ingress.grant.revoke.v1", "ingress.grant.v1", "ingress.grants.sweep.v1", "ingress.listeners.observe.v1", "ingress.observe.v1", "ingress.persona.clear.v1", "ingress.persona.set.v1", "ingress.personas.observe.v1", "ingress.pin.v1", "ingress.poll.v1", "ingress.rebind.v1", "ingress.revoke.v1", "ingress.share.v1", "ingress.shares.sweep.v1", "ingress.unbind.v1", "ingress.unpin.v1", "ingress.witness.v1"},
		"kernel":         {"kernel.approval.save.v1", "kernel.delegation.grant.v1"},
		"network":        {"network.verify.v1"},
		"pipelines":      {"pipelines.observe.v1"},
		"pools":          {"pool.borrow.v1", "pool.fill.read.v1", "pool.fill.v1", "pool.grants.read.v1", "pool.observe.v1", "pool.reset.v1", "pool.return.v1"},
		"secrets":        {"secrets.bind.v1", "secrets.bindings.observe.v1", "secrets.provider.delete.v1", "secrets.provider.items.v1", "secrets.provider.upsert.v1", "secrets.providers.observe.v1", "secrets.run.v1", "secrets.store.v1", "secrets.test.v1", "secrets.unbind.v1"},
		"tickets":        {"tickets.resolve.v1", "tickets.snapshots.observe.v1"},
		"vpn":            vpn,
		"work":           {"plan.apply.v1", "work.cleanup.v1", "work.cleanup.verify.v1", "work.continue.v1", "work.finish.v1", "work.plan.v1", "work.project.approve.v1", "work.start.v1"},
	}
	if len(byInstance) != len(wantAdapters) {
		t.Fatalf("the registry with no instance configured: %v", byInstance)
	}
	for adapter, want := range wantAdapters {
		got := slices.Clone(byInstance[adapter])
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Fatalf("the registry adapter %s with no instance configured: got %v, want %v", adapter, got, want)
		}
	}
}

// The deepest socket a gate binds, the daemon's sw-api.sock, fits macOS's 103 bytes and
// binds under ShortDir, even under macOS's own temporary directory.
func TestAShortDirectoryLeavesRoomForTheDeepestSocketUnderMacOSsLimit(t *testing.T) {
	for _, tmp := range []string{os.TempDir(), "/var/folders/dt/y1dn40lj5flb31vq7546v6v80000gn/T/"} {
		t.Setenv("TMPDIR", tmp)
		dir := gates.ShortDir(t, "fg")
		deepest := filepath.Join(dir, ".local", "state", "somewhere", "sw-api.sock")
		if err := os.MkdirAll(filepath.Dir(deepest), 0o700); err != nil {
			t.Fatal(err)
		}
		listener, err := net.Listen("unix", deepest)
		if len(filepath.Join(dir, "api.sock")) >= 100 || len(deepest) > 103 || err != nil {
			t.Fatalf("under TMPDIR %s: %s, %d bytes: %v", tmp, deepest, len(deepest), err)
		}
		_ = listener.Close()
	}
}
