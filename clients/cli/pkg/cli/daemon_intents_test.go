package cli

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
)

func TestReconcileSkipsLiveInFlightLockedIntentAndReconcilesOrphanedIntent(t *testing.T) {
	f := newFakeForged(t)
	authority := f.authority

	writerReport := &bytes.Buffer{}
	writer := newDaemonAccess(f.socket, f.intents, writerReport)

	liveIntent := contract.Intent{
		ContractVersion: contract.ContractVersionV9,
		Key:             "cli-LIVE1234567890",
		Capability:      "claims.assert.v1",
		Authority:       authority,
		Schema:          f.schema,
		PayloadDigest:   "sha256:0000",
	}
	orphanedIntent := contract.Intent{
		ContractVersion: contract.ContractVersionV9,
		Key:             "cli-ORPHAN12345678",
		Capability:      "claims.assert.v1",
		Authority:       authority,
		Schema:          f.schema,
		PayloadDigest:   "sha256:1111",
	}

	// Simulate an active writer holding the advisory flock on liveIntent while persisting it.
	unlockLive, err := writer.lockIntent(liveIntent.Key)
	if err != nil {
		t.Fatalf("lock live intent: %v", err)
	}
	defer unlockLive()
	if err := writer.persist(liveIntent); err != nil {
		t.Fatalf("persist live intent: %v", err)
	}

	// Simulate a previously crashed writer: persisted .json with no active flock.
	if err := writer.persist(orphanedIntent); err != nil {
		t.Fatalf("persist orphaned intent: %v", err)
	}

	// Concurrent read-only CLI opens the daemon and calls reconcile().
	readerReport := &bytes.Buffer{}
	reader := newDaemonAccess(f.socket, f.intents, readerReport)
	if err := reader.reconcile(context.Background()); err != nil {
		t.Fatalf("reconcile: %v", err)
	}

	// Live intent must NOT be reported as lost and its file must survive intact.
	if strings.Contains(readerReport.String(), liveIntent.Key) {
		t.Fatalf("reconcile falsely reported live in-flight intent:\n%s", readerReport.String())
	}
	if _, err := os.Stat(writer.intentPath(liveIntent.Key)); err != nil {
		t.Fatalf("reconcile deleted live in-flight intent file: %v", err)
	}

	// Orphaned intent MUST have been reconciled and removed.
	if !strings.Contains(readerReport.String(), orphanedIntent.Key) {
		t.Fatalf("reconcile missed orphaned intent:\n%s", readerReport.String())
	}
	if _, err := os.Stat(writer.intentPath(orphanedIntent.Key)); !os.IsNotExist(err) {
		t.Fatalf("orphaned intent file should be removed, stat err=%v", err)
	}

	// Once the writer unlocks without forgetting (e.g. crashed), a subsequent reconcile settles it.
	unlockLive()
	readerReport.Reset()
	if err := reader.reconcile(context.Background()); err != nil {
		t.Fatalf("reconcile after release: %v", err)
	}
	if !strings.Contains(readerReport.String(), liveIntent.Key) {
		t.Fatalf("reconcile did not settle released intent:\n%s", readerReport.String())
	}
	if _, err := os.Stat(writer.intentPath(liveIntent.Key)); !os.IsNotExist(err) {
		t.Fatalf("released intent file should be removed, stat err=%v", err)
	}
}
