package gates_test

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/tools/internal/gates"
	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/contract"
	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/kernel"
)

// Phase 1B review #2 against the Rust swd, through Pair: A coordinates a live host upgrade
// of its enrolled peer B. A carries host.upgrade.v1 to B as the person who asked, as the
// child of A's own Operation, under A's proxy, so B admits it past the proxy's principal
// and parent checks (sw_kernel::proxy) rather than refusing a root daemon principal. B runs
// its own updater and answers with live evidence, which A requires; a peer whose executor
// is only simulated is refused.

const liveConvergence = "updates:\n  experimental_convergence: true\n  live_convergence: true\n"

const simulatedConvergence = "updates:\n  experimental_convergence: true\n"

// convergeApprovals are the pair's saved approvals and the convergence verbs, so neither
// daemon asks before an upgrade.
const convergeApprovals = `- {principal: "*@*", action: "kernel.daemon.enroll.v1", resources: ["*"], scope: user}
- {principal: "*@*", action: "kernel.daemon.revoke.v1", resources: ["*"], scope: user}
- {principal: "*@*", action: "machine.*", resources: ["*"], scope: user}
- {principal: "*@*", action: "host.upgrade.v1", resources: ["*"], scope: user}
- {principal: "*@*", action: "release.quarantine.v1", resources: ["*"], scope: user}
`

// fakeUpdater stands in for B's ~/.local/bin/sw: `sw update --version <v> --stage-only`
// commits a release-manifest.json under releases/ and answers as the Go updater does.
const fakeUpdater = `#!/bin/sh
v=""; prev=""
for a in "$@"; do
  if [ "$prev" = "--version" ]; then v="$a"; fi
  prev="$a"
done
dir="$HOME/.local/share/somewhere/releases/$v-gate"
mkdir -p "$dir"
printf '{"channel":"stable","schema_version":2,"version":"%s"}' "$v" > "$dir/release-manifest.json"
printf '%s\n' "$*" >> "$HOME/updater-calls.log"
printf '{"version":"%s","active_path":"%s/.local/bin/sw","release_dir":"%s","staged":true}\n' "$v" "$HOME" "$dir"
`

// convergePair starts a pair with A live and B as configured, B's updater faked, and enrols
// each on the other.
func convergePair(t *testing.T, peerConfig string) (*gates.Pair, string, string) {
	t.Helper()
	approvals := convergeApprovals
	p := gates.StartPairSides(t,
		gates.PairSide{Config: liveConvergence, Approvals: &approvals},
		gates.PairSide{
			Config: peerConfig, Approvals: &approvals,
			Executables: map[string]string{".local/bin/sw": fakeUpdater},
		})
	idA, idB := enrolPair(t, p)
	// A carries only to a peer its link has exchanged with since the enrolment.
	waitRow(t, p.A, idB, 20*time.Second, "answering", func(row map[string]any) bool { return row["reachable"] == true })
	return p, idA, idB
}

// upgradePeer submits host.upgrade.v1 for B at A, as the CLI sends it to its own daemon,
// and answers the settled Operation as A serves it.
func upgradePeer(t *testing.T, p *gates.Pair, idA, idB, key string) map[string]any {
	t.Helper()
	arguments := map[string]any{"target_version": "v0.47.0", "host": idB, "dry_run": true}
	digest, err := kernel.DigestOf(arguments)
	if err != nil {
		t.Fatal(err)
	}
	status, data, err := p.A.Do(http.MethodPost, "/v1/intents", map[string]any{
		"contract_version": contract.ContractVersionV9, "key": key, "capability": "host.upgrade.v1",
		"schema": schemaIn(t, p.A, "host.upgrade.v1"), "authority": idA,
		"arguments": arguments, "payload_digest": digest,
	})
	if err != nil || (status != http.StatusAccepted && status != http.StatusOK) {
		t.Fatalf("host.upgrade.v1 at A: %d %v %s", status, err, data)
	}
	var accepted contract.Operation
	if err := json.Unmarshal(data, &accepted); err != nil {
		t.Fatalf("host.upgrade.v1 at A answered %s: %v", data, err)
	}
	var settled map[string]any
	within(t, 30*time.Second, "host.upgrade.v1 settling at A", func() bool {
		status, raw, err := p.A.Do(http.MethodGet, "/v1/operations/"+accepted.ID, nil)
		if err != nil || status != http.StatusOK || json.Unmarshal(raw, &settled) != nil {
			return false
		}
		state, _ := settled["state"].(string)
		return !unsettled(contract.OperationState(state))
	})
	return settled
}

func TestAPeerHostUpgradeIsCarriedAsThePersonAndCountsOnlyWhenLive(t *testing.T) {
	p, idA, idB := convergePair(t, liveConvergence)
	op := upgradePeer(t, p, idA, idB, "converge-peer-live")
	data, _ := json.Marshal(op)
	if op["state"] != string(contract.OperationStateSucceeded) {
		t.Fatalf("A's host.upgrade.v1 of B did not succeed: %s", data)
	}
	// The wire Operation carries the output's members in its result.
	output, _ := op["result"].(map[string]any)
	digest, _ := output["manifest_digest"].(string)
	if output["executor"] != "live" || !strings.HasPrefix(digest, "sha256:") || len(digest) != 71 {
		t.Fatalf("A's output carries no live evidence: %s", data)
	}
	if output["host"] != idB {
		t.Fatalf("A's output names another host: %s", data)
	}
	// B ran its own updater, staging only: the carried Intent was admitted there.
	calls, err := os.ReadFile(filepath.Join(p.B.Home, "updater-calls.log"))
	if err != nil || !strings.Contains(string(calls), "--stage-only") || strings.Contains(string(calls), "sudo") {
		t.Fatalf("B's updater calls: %v %s", err, calls)
	}
	if _, err := os.Stat(filepath.Join(p.A.Home, "updater-calls.log")); err == nil {
		t.Fatalf("A ran an updater for B's upgrade")
	}
}

func TestASimulatedPeersHostUpgradeIsRefused(t *testing.T) {
	p, idA, idB := convergePair(t, simulatedConvergence)
	op := upgradePeer(t, p, idA, idB, "converge-peer-simulated")
	data, _ := json.Marshal(op)
	if op["state"] != string(contract.OperationStateFailed) || !strings.Contains(string(data), "without live evidence") {
		t.Fatalf("A accepted a simulated peer's upgrade: %s", data)
	}
}
