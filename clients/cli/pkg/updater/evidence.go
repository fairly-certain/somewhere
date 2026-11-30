package updater

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
)

const (
	EvidenceSchemaVersion     = 1
	EvidenceKindRolled        = "host.upgrade.rolled_back"
	EvidenceKindPinned        = "host.upgrade.blocked_pinned"
	EvidenceKindGuestRolled   = "guest.upgrade.rolled_back"
	EvidenceKindGatewayRolled = "gateway.upgrade.rolled_back"
)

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
