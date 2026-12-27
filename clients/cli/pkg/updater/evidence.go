package updater

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
)

const (
	EvidenceSchemaVersion     = 1
	EvidenceKindRolled        = "host.upgrade.rolled_back"
	EvidenceKindPinned        = "host.upgrade.blocked_pinned"
	EvidenceKindGuestRolled   = "guest.upgrade.rolled_back"
	EvidenceKindGatewayRolled = "gateway.upgrade.rolled_back"

	UpgradeReceiptSchemaVersion          = 1
	MaxUpgradeReceipts                   = 50
	MaxUpgradeReceiptsBytes              = 1 << 20
	UpgradeReceiptReasonOK               = "ok"
	UpgradeReceiptReasonHealthGateFailed = "SW_UPDATE_HEALTH_GATE_FAILED"
)

// UpgradeReceipt is a structured schema v1 NDJSON receipt appended on host activation
// and automatic rollback (bounded ring buffer keeping the most recent 50 receipts).
type UpgradeReceipt struct {
	SchemaVersion int    `json:"schema_version" yaml:"schema_version"`
	ID            string `json:"id" yaml:"id"`
	Timestamp     string `json:"timestamp" yaml:"timestamp"`
	HostOS        string `json:"host_os" yaml:"host_os"`
	HostArch      string `json:"host_arch" yaml:"host_arch"`
	FromVersion   string `json:"from_version" yaml:"from_version"`
	ToVersion     string `json:"to_version" yaml:"to_version"`
	FromDigest    string `json:"from_digest" yaml:"from_digest"`
	ToDigest      string `json:"to_digest" yaml:"to_digest"`
	Channel       string `json:"channel,omitempty" yaml:"channel,omitempty"`
	DurationMS    int64  `json:"duration_ms" yaml:"duration_ms"`
	HealthGateMS  int64  `json:"health_gate_ms" yaml:"health_gate_ms"`
	RolledBack    bool   `json:"rolled_back" yaml:"rolled_back"`
	Reason        string `json:"reason" yaml:"reason"`
	Detail        string `json:"detail,omitempty" yaml:"detail,omitempty"`
	RollbackOK    *bool  `json:"rollback_ok,omitempty" yaml:"rollback_ok,omitempty"`
}

// UpgradeEvidence is a structured NDJSON evidence packet emitted on host, guest,
// or gateway upgrade blocks (SW_GENERATION_PINNED) or automatic rollbacks.
type UpgradeEvidence struct {
	SchemaVersion    int      `json:"schema_version" yaml:"schema_version"`
	Kind             string   `json:"kind" yaml:"kind"`
	Timestamp        string   `json:"timestamp" yaml:"timestamp"`
	HostOS           string   `json:"host_os" yaml:"host_os"`
	HostArch         string   `json:"host_arch" yaml:"host_arch"`
	FromVersion      string   `json:"from_version" yaml:"from_version"`
	ToVersion        string   `json:"to_version" yaml:"to_version"`
	ManifestDigest   string   `json:"manifest_digest" yaml:"manifest_digest"`
	ReasonCode       string   `json:"reason_code" yaml:"reason_code"`
	Summary          string   `json:"summary" yaml:"summary"`
	Detail           string   `json:"detail" yaml:"detail"`
	RollbackTarget   string   `json:"rollback_target" yaml:"rollback_target"`
	RollbackOK       bool     `json:"rollback_ok" yaml:"rollback_ok"`
	Target           string   `json:"target,omitempty" yaml:"target,omitempty"`
	BootID           string   `json:"boot_id,omitempty" yaml:"boot_id,omitempty"`
	PinnedOperations []string `json:"pinned_operations,omitempty" yaml:"pinned_operations,omitempty"`
}

// UpgradeEvidencePath returns <home>/.local/state/somewhere/upgrade-evidence.jsonl.
func UpgradeEvidencePath(home string) string {
	return filepath.Join(home, ".local", "state", "somewhere", "upgrade-evidence.jsonl")
}

// AppendUpgradeEvidence durably appends one JSON line to upgrade-evidence.jsonl via atomicfile.Write.
func AppendUpgradeEvidence(home string, packet UpgradeEvidence) error {
	if home == "" {
		return nil
	}
	if packet.SchemaVersion == 0 {
		packet.SchemaVersion = EvidenceSchemaVersion
	}
	line, err := json.Marshal(packet)
	if err != nil {
		return err
	}
	path := UpgradeEvidencePath(home)
	existing, err := os.ReadFile(filepath.Clean(path)) // #nosec G304 -- derived from HomeDir.
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	buf := make([]byte, 0, len(existing)+len(line)+2)
	buf = append(buf, existing...)
	if len(buf) > 0 && buf[len(buf)-1] != '\n' {
		buf = append(buf, '\n')
	}
	buf = append(buf, line...)
	buf = append(buf, '\n')
	return atomicfile.Write(path, buf, 0o600, 0o700)
}

func appendUpgradeEvidence(home string, packet UpgradeEvidence) error {
	return AppendUpgradeEvidence(home, packet)
}

// UpgradeReceiptsPath returns <home>/.local/state/somewhere/upgrade-receipts.jsonl.
func UpgradeReceiptsPath(home string) string {
	return filepath.Join(home, ".local", "state", "somewhere", "upgrade-receipts.jsonl")
}

func newReceiptID() string {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "rcpt_0000000000000000"
	}
	return "rcpt_" + hex.EncodeToString(raw[:])
}

// AppendUpgradeReceipt durably appends one JSON line to upgrade-receipts.jsonl via
// atomicfile.Write (0600 file, 0700 dir), refusing symlink ancestors, clamping
// durations to non-negative values, and keeping at most MaxUpgradeReceipts (50)
// most recent entries within MaxUpgradeReceiptsBytes (1 MiB).
func AppendUpgradeReceipt(home string, receipt UpgradeReceipt) error {
	if home == "" {
		return nil
	}
	if receipt.SchemaVersion == 0 {
		receipt.SchemaVersion = UpgradeReceiptSchemaVersion
	}
	if receipt.ID == "" {
		receipt.ID = newReceiptID()
	}
	receipt.DurationMS = max(0, receipt.DurationMS)
	receipt.HealthGateMS = max(0, receipt.HealthGateMS)
	line, err := json.Marshal(receipt)
	if err != nil {
		return err
	}
	path := UpgradeReceiptsPath(home)
	if err := validateNoSymlinkAncestors(home, path); err != nil {
		return err
	}
	var lines []string
	existing, err := readBoundedRegularFile(home, path, MaxUpgradeReceiptsBytes)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if len(existing) > 0 {
		for _, raw := range strings.Split(string(existing), "\n") {
			if trimmed := strings.TrimSpace(raw); trimmed != "" {
				lines = append(lines, trimmed)
			}
		}
	}
	lines = append(lines, string(line))
	if len(lines) > MaxUpgradeReceipts {
		lines = lines[len(lines)-MaxUpgradeReceipts:]
	}
	totalBytes := 0
	for _, l := range lines {
		totalBytes += len(l) + 1
	}
	for len(lines) > 1 && totalBytes > MaxUpgradeReceiptsBytes {
		totalBytes -= len(lines[0]) + 1
		lines = lines[1:]
	}
	if totalBytes > MaxUpgradeReceiptsBytes {
		return fmt.Errorf("upgrade receipt exceeds maximum file size of %d bytes", MaxUpgradeReceiptsBytes)
	}
	buf := strings.Join(lines, "\n") + "\n"
	return atomicfile.Write(path, []byte(buf), 0o600, 0o700)
}
