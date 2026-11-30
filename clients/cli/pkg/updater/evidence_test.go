package updater

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestAppendUpgradeEvidenceSupportsGuestAndGatewayRollbacks(t *testing.T) {
	t.Parallel()
	home := t.TempDir()

	guestPacket := UpgradeEvidence{
		Kind:           EvidenceKindGuestRolled,
		Timestamp:      "2026-11-26T20:00:00Z",
		HostOS:         "linux",
		HostArch:       "amd64",
		FromVersion:    "v1.0.0",
		ToVersion:      "v1.1.0",
		ManifestDigest: "sha256:1111111111111111111111111111111111111111111111111111111111111111",
		ReasonCode:     "SW_GUEST_UPGRADE_HEALTH_FAILED",
		Summary:        "guest hot-swap failed health ping and rolled back",
		Detail:         "post-swap ping timed out",
		RollbackTarget: "v1.0.0",
		RollbackOK:     true,
		Target:         "firecracker/int-9313",
		BootID:         "11111111-2222-3333-4444-555555555555",
	}
	gatewayPacket := UpgradeEvidence{
		Kind:           EvidenceKindGatewayRolled,
		Timestamp:      "2026-11-26T20:01:00Z",
		HostOS:         "linux",
		HostArch:       "amd64",
		FromVersion:    "v1.0.0",
		ToVersion:      "v1.1.0",
		ManifestDigest: "sha256:2222222222222222222222222222222222222222222222222222222222222222",
		ReasonCode:     "SW_VPN_UPGRADE_HEALTH_FAILED",
		Summary:        "gateway upgrade failed /v1/health and rolled back",
		Detail:         "forge-vpn-proxy is failed",
		RollbackTarget: "/usr/local/sbin/sw-vpnd.previous",
		RollbackOK:     true,
		Target:         "forge-work-vpn.example.ts.net",
	}

	if err := AppendUpgradeEvidence(home, guestPacket); err != nil {
		t.Fatalf("append guest evidence: %v", err)
	}
	if err := AppendUpgradeEvidence(home, gatewayPacket); err != nil {
		t.Fatalf("append gateway evidence: %v", err)
	}
	// Empty home is a clean no-op.
	if err := AppendUpgradeEvidence("", guestPacket); err != nil {
		t.Fatalf("append empty home: %v", err)
	}

	raw, err := os.ReadFile(UpgradeEvidencePath(home))
	if err != nil {
		t.Fatalf("read evidence file: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 {
		t.Fatalf("want 2 NDJSON lines, got %d:\n%s", len(lines), raw)
	}

	var gotGuest, gotGateway UpgradeEvidence
	if err := json.Unmarshal([]byte(lines[0]), &gotGuest); err != nil {
		t.Fatalf("unmarshal guest evidence: %v", err)
	}
	if err := json.Unmarshal([]byte(lines[1]), &gotGateway); err != nil {
		t.Fatalf("unmarshal gateway evidence: %v", err)
	}
	if gotGuest.SchemaVersion != EvidenceSchemaVersion || gotGuest.Kind != "guest.upgrade.rolled_back" ||
		gotGuest.Target != "firecracker/int-9313" || gotGuest.BootID != "11111111-2222-3333-4444-555555555555" || !gotGuest.RollbackOK {
		t.Fatalf("unexpected guest packet: %+v", gotGuest)
	}
	if gotGateway.SchemaVersion != EvidenceSchemaVersion || gotGateway.Kind != "gateway.upgrade.rolled_back" ||
		gotGateway.Target != "forge-work-vpn.example.ts.net" || gotGateway.BootID != "" || !gotGateway.RollbackOK {
		t.Fatalf("unexpected gateway packet: %+v", gotGateway)
	}
	if strings.Contains(lines[1], `"boot_id"`) {
		t.Fatalf("empty boot_id should be omitted: %s", lines[1])
	}
}
