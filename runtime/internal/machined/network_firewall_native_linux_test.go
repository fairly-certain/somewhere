package machined

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

const firewallEmptyIP = `*filter
:INPUT DROP [0:0]
:FORWARD DROP [0:0]
:OUTPUT ACCEPT [0:0]
:DOCKER-USER - [0:0]
-A FORWARD -j DOCKER-USER
COMMIT
`

func firewallFixture(t *testing.T) NetworkFirewallPlan {
	t.Helper()
	topology, lease := networkNativeFixtures(t)
	topology.Stage = "topology-ready"
	topology.BridgeIndex = 17
	plan, err := renderNetworkFirewall(topology, []NetworkLease{lease})
	if err != nil {
		t.Fatal(err)
	}
	return plan
}
func firewallConfiguredIP() string {
	return `*filter
:INPUT DROP [0:0]
:FORWARD DROP [0:0]
:OUTPUT ACCEPT [0:0]
:DOCKER-USER - [0:0]
:FGaaaaaaaaaaaaaaaaaaaa - [0:0]
-A INPUT -i swbr0 -m comment --comment "forge:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:hook" -j FGaaaaaaaaaaaaaaaaaaaa
-A OUTPUT -o swbr0 -m comment --comment "forge:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:hook" -j FGaaaaaaaaaaaaaaaaaaaa
-A FORWARD -i swbr0 -m comment --comment "forge:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:hook" -j FGaaaaaaaaaaaaaaaaaaaa
-A FORWARD -o swbr0 -m comment --comment "forge:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:hook" -j FGaaaaaaaaaaaaaaaaaaaa
-A FORWARD -j DOCKER-USER
-A FGaaaaaaaaaaaaaaaaaaaa -s 172.31.240.0/24 -i swbr0 -j ACCEPT
-A FGaaaaaaaaaaaaaaaaaaaa -s 0.0.0.0/32 -d 255.255.255.255/32 -i swbr0 -p udp -m udp --sport 68 --dport 67 -j ACCEPT
-A FGaaaaaaaaaaaaaaaaaaaa -d 172.31.240.0/24 -o swbr0 -j ACCEPT
-A FGaaaaaaaaaaaaaaaaaaaa -o swbr0 -p udp -m udp --sport 67 --dport 68 -j ACCEPT
-A FGaaaaaaaaaaaaaaaaaaaa -m comment --comment "forge:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:chain" -j RETURN
COMMIT
`
}
func TestNetworkIPTablesDeltaPreservesForeignRulesAndPolicies(t *testing.T) {
	t.Parallel()
	plan := firewallFixture(t)
	delta, err := networkIPTablesDelta(plan, firewallEmptyIP)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"-F ", "-P ", "-X ", "DOCKER", ":INPUT", ":FORWARD", ":OUTPUT"} {
		if strings.Contains(delta, forbidden) {
			t.Fatal("batch touches unrelated policy", delta)
		}
	}
	if !strings.Contains(delta, "-I FORWARD 1 -i swbr0") || !strings.Contains(delta, "-I FORWARD 1 -o swbr0") {
		t.Fatal("Forge hooks cannot precede Docker DROP rules", delta)
	}
	complete := firewallConfiguredIP()
	if delta, err := networkIPTablesDelta(plan, complete); err != nil || delta != "" {
		t.Fatal("save normalisation triggered a rewrite", delta, err)
	}
	// A foreign rule before our scoped hooks moves only those hooks, leaving
	// foreign declarations, rules and the chain policy outside the batch.
	moved := strings.Replace(complete, "-A FORWARD -i swbr0", "-A FORWARD -j DOCKER-USER\n-A FORWARD -i swbr0", 1)
	delta, err = networkIPTablesDelta(plan, moved)
	if err != nil || delta == "" || strings.Contains(delta, "DOCKER-USER") {
		t.Fatal("hook repair changed a foreign rule", delta, err)
	}
	for _, foreign := range []string{
		strings.Replace(complete, "-A FGaaaaaaaaaaaaaaaaaaaa -s", "-A FGaaaaaaaaaaaaaaaaaaaa -j DROP\n-A FGaaaaaaaaaaaaaaaaaaaa -s", 1),
		strings.Replace(complete, "-A INPUT -i swbr0", "-A INPUT -i eth0", 1),
		strings.Replace(complete, "-A FORWARD -j DOCKER-USER", `-A FORWARD -m comment --comment "-j" -j FGaaaaaaaaaaaaaaaaaaaa`, 1),
		strings.Replace(complete, "-A FORWARD -j DOCKER-USER", "-A FORWARD -m comment --comment \"forge:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:foreign\" -j DROP", 1),
	} {
		if _, err := networkIPTablesDelta(plan, foreign); err == nil {
			t.Fatal("overwrote foreign firewall ownership")
		}
	}
}
func TestNetworkNFTDeltaRejectsForeignChangesAndRetainsUnrelatedTables(t *testing.T) {
	t.Parallel()
	plan := firewallFixture(t)
	known := []NetworkFirewallPlan{plan}
	listed := firewallNFTList(t, plan)
	if delta, err := networkNFTDelta(plan, known, listed); err != nil || delta != "" {
		t.Fatal("kernel handles caused policy replacement", delta, err)
	}
	foreign := strings.Replace(string(listed), "forge:"+plan.NetworkID, "foreign-owner", 1)
	if _, err := networkNFTDelta(plan, known, []byte(foreign)); err == nil {
		t.Fatal("adopted another table owner")
	}
	foreign = strings.Replace(string(listed), `"expr":[`, `"expr":[{"accept":null},`, 1)
	if _, err := networkNFTDelta(plan, known, []byte(foreign)); err == nil {
		t.Fatal("erased unrecorded rule effects")
	}
	topology, lease := networkNativeFixtures(t)
	topology.Stage = "topology-ready"
	topology.BridgeIndex = 17
	lease.Address = "172.31.240.3"
	next, err := renderNetworkFirewall(topology, []NetworkLease{lease})
	if err != nil {
		t.Fatal(err)
	}
	delta, err := networkNFTDelta(next, append(known, next), listed)
	if err != nil {
		t.Fatal(err)
	}
	var batch struct {
		NFTables []map[string]map[string]map[string]any `json:"nftables"`
	}
	if err := json.Unmarshal([]byte(delta), &batch); err != nil {
		t.Fatal(err)
	}
	deletes := 0
	for _, command := range batch.NFTables {
		for operation, objects := range command {
			if operation != "add" && operation != "delete" {
				t.Fatal("unexpected global operation", operation)
			}
			for kind, value := range objects {
				table := value["table"]
				if kind == "table" {
					table = value["name"]
				}
				if table != "forge_aaaaaaaaaaaaaaaaaaaa" {
					t.Fatal("modified an unrelated table", value)
				}
			}
			if operation == "delete" {
				deletes++
			}
		}
	}
	if deletes != 2 {
		t.Fatal("replacement is not one complete owned-table transaction", delta)
	}
	unrelated := []byte(`{"nftables":[{"table":{"family":"inet","name":"corporate","handle":1}},{"chain":{"family":"inet","table":"corporate","name":"drop","policy":"drop"}}]}`)
	if delta, err := networkNFTDelta(plan, known, unrelated); err != nil || strings.Contains(delta, "corporate") || strings.Contains(delta, "delete") {
		t.Fatal("foreign tables leaked into initialisation", delta, err)
	}
}
func TestNativeNetworkFirewallChecksBeforeEffectsAndRequiresReadback(t *testing.T) {
	t.Parallel()
	plan := firewallFixture(t)
	listed := string(firewallNFTList(t, plan))
	complete := firewallConfiguredIP()
	fake := &runner.Fake{Responses: networkReplies("1", `{"nftables":[]}`, firewallEmptyIP, "", "", "", "", listed, complete)}
	observed, err := (nativeFirewall{runner: fake}).Ensure(t.Context(), plan, []NetworkFirewallPlan{plan})
	if err != nil || observed != plan.PolicySHA256 {
		t.Fatal(observed, err)
	}
	calls, _ := fake.Snapshot()
	if len(calls) != 9 {
		t.Fatal("unexpected effect sequence", len(calls))
	}
	for index, expected := range []string{"sysctl", "nft", "iptables-nft-save", "nft", "iptables-nft-restore", "nft", "iptables-nft-restore", "nft", "iptables-nft-save"} {
		if filepath.Base(calls[index].Name) != expected {
			t.Fatal("preflight or readback was bypassed", calls)
		}
	}
	if strings.Join(calls[3].Args, " ") != "--check --json --file -" || strings.Join(calls[4].Args, " ") != "--test --noflush" || strings.Join(calls[6].Args, " ") != "--noflush" {
		t.Fatal("validation or non-flushing restore was omitted", calls)
	}
	if strings.Join(calls[0].Args, " ") != "-n net.ipv4.ip_forward" {
		t.Fatal("changed host forwarding")
	}
	// A ready retry performs observation only, never rebuilding its chains.
	fake = &runner.Fake{Responses: networkReplies("1", listed, complete, listed, complete)}
	if _, err := (nativeFirewall{runner: fake}).Ensure(t.Context(), plan, []NetworkFirewallPlan{plan}); err != nil {
		t.Fatal(err)
	}
	calls, _ = fake.Snapshot()
	if len(calls) != 5 {
		t.Fatal("ready retry altered the policy")
	}
	fake = &runner.Fake{Responses: networkReplies("0")}
	if _, err := (nativeFirewall{runner: fake}).Ensure(t.Context(), plan, []NetworkFirewallPlan{plan}); err == nil {
		t.Fatal("enabled host forwarding implicitly")
	}
	calls, _ = fake.Snapshot()
	if len(calls) != 1 {
		t.Fatal("disabled forwarding reached effects")
	}
	fake = &runner.Fake{Responses: networkReplies("1", `{"nftables":[]}`, firewallEmptyIP)}
	fake.Responses = append(fake.Responses, runner.FakeResult{Err: errors.New("syntax rejected"), Result: runner.Result{Stderr: []byte("invalid nft expression")}})
	if _, err := (nativeFirewall{runner: fake}).Ensure(t.Context(), plan, []NetworkFirewallPlan{plan}); err == nil || !strings.Contains(err.Error(), "invalid nft expression") || !strings.Contains(err.Error(), "/usr/sbin/nft") {
		t.Fatal("invalid candidate lost its diagnostic", err)
	}
	calls, _ = fake.Snapshot()
	if len(calls) != 4 {
		t.Fatal("candidate syntax failure reached a mutation")
	}
	fake = &runner.Fake{Responses: networkReplies("1", `{"nftables":[]}`, firewallEmptyIP, "", "", "", "", `{"nftables":[]}`, complete)}
	if _, err := (nativeFirewall{runner: fake}).Ensure(t.Context(), plan, []NetworkFirewallPlan{plan}); err == nil {
		t.Fatal("missing native readback advertised readiness")
	}
}
func TestNetworkIPTablesBatchPassesNativeTranslation(t *testing.T) {
	t.Parallel()
	binary, err := exec.LookPath("iptables-restore-translate")
	if err != nil {
		t.Skip("iptables translation tool is unavailable")
	}
	plan := firewallFixture(t)
	batch, err := networkIPTablesDelta(plan, firewallEmptyIP)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "filter.restore")
	if err := os.WriteFile(path, []byte(batch), 0600); err != nil {
		t.Fatal(err)
	}
	translated, err := exec.CommandContext(t.Context(), binary, "-f", path).CombinedOutput()
	if err != nil {
		t.Fatalf("native parser rejected generated batch: %s %v", translated, err)
	}
	if !strings.Contains(string(translated), "swbr0") {
		t.Fatal("translation omitted the scoped hooks")
	}
}
func TestFirewallSaveQuotingCannotInventOwnership(t *testing.T) {
	t.Parallel()
	plan := firewallFixture(t)
	text := strings.Replace(firewallEmptyIP, "COMMIT", `-A INPUT -m comment --comment "literal -j FGaaaaaaaaaaaaaaaaaaaa" -j DROP`+"\nCOMMIT", 1)
	delta, err := networkIPTablesDelta(plan, text)
	if err != nil || strings.Contains(delta, "literal") {
		t.Fatal("quoted comment became a rule reference", delta, err)
	}
	if _, err := networkIPTablesDelta(plan, firewallEmptyIP+`-A INPUT --comment "unterminated`); err == nil {
		t.Fatal("accepted an ambiguous save stream")
	}
	// Ensure stdin contains only the selected table, not shell-expanded values.
	fake := &runner.Fake{Responses: networkReplies("1", `{"nftables":[]}`, firewallEmptyIP, "", "", "", "", string(firewallNFTList(t, plan)), firewallConfiguredIP())}
	if _, err := (nativeFirewall{runner: fake}).Ensure(t.Context(), plan, []NetworkFirewallPlan{plan}); err != nil {
		t.Fatal(err)
	}
	calls, _ := fake.Snapshot()
	data, err := io.ReadAll(calls[6].Stdin)
	if err != nil || !strings.HasPrefix(string(data), "*filter\n") {
		t.Fatal("restore did not receive a bounded typed batch", err)
	}
}

// Captured nftables readback, with only Forge tables retained and synthetic IDs.
// Unlike firewallNFTList, this fixture includes the native payload dependency
// elimination and ARP match ordering observed after the first real lease.
func TestNetworkFirewallLeasePolicyMatchesNativeCanonicalReadback(t *testing.T) {
	t.Parallel()
	state, err := os.ReadFile("testdata/nft-first-lease.json")
	if err != nil {
		t.Fatal(err)
	}
	plan := firewallFixture(t)
	delta, err := networkNFTDelta(plan, []NetworkFirewallPlan{plan}, state)
	if err != nil || delta != "" {
		t.Fatal("canonical readback lost journal identity", delta, err)
	}
}
