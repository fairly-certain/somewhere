// Package machined owns Forge's Linux host runtime and its durable records.
// Clients use the local protocol rather than opening the registry themselves.
package machined

import (
	"context"
	"crypto/sha256"
	"database/sql"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/runtime/internal/conversion"
	_ "modernc.org/sqlite" // Register the pure-Go SQLite driver for all release architectures.
)

// registryVersion is the schema this build creates and opens.
const registryVersion = 72

// registryFloor is the oldest schema this build opens. It equals
// registryVersion: no older store remains, so none is upgraded.
const registryFloor = registryVersion

// registrySchema creates every table, index and trigger of registryVersion in
// an empty registry, with its two seed rows.
//
//go:embed registry_schema.sql
var registrySchema string

// registryState holds shared runtime metadata and workflow coordination.
// SQLite publishes source evidence and machine ledger entries together.
type registryState struct {
	db                  *sql.DB
	lock                *os.File
	directory           string
	portableRestoreMu   sync.Mutex
	portableRestoreWork map[portableRestoreKey]*portableRestoreOperation
	exportFiles         exportStorage
	storageMu           sync.Mutex
	captureMu           sync.Mutex
	relays              brokerRelays
	storage             storageHost
	diskHost            diskHost
	identityMu          sync.Mutex
	identities          identityHost
	destructionMu       sync.Mutex
	stateMu             sync.Mutex
	stateWork           map[string]chan struct{}
	snapshots           snapshotHost
	restorer            resumeHost
	memoryFiles         memoryCleanupHost
	launchMu            sync.Mutex
	guestIdentityMu     sync.Mutex
	guestStreams        map[string]uint32
	preparations        map[string]*coldPreparation
	launcher            launchHost
	observations        observationCache
	networkMu           sync.Mutex
	network             networkHost
	networkServices     networkServicesHost
	resolver            networkResolverHost
	firewall            networkFirewallHost
	logger              *slog.Logger
}

// Migration is source discovery until a converter supplies the later evidence.
// Source metadata must never be interpreted as a bootable destination.
type Migration struct {
	ID          string             `json:"id"`
	SourceHost  string             `json:"source_host"`
	Project     string             `json:"project"`
	Stage       string             `json:"stage"`
	InventoryID string             `json:"inventory_id"`
	FirstSeen   time.Time          `json:"first_seen"`
	LastSeen    time.Time          `json:"last_seen"`
	Source      conversion.Machine `json:"source"`
}

type InventoryReceipt struct {
	InventoryID  string   `json:"inventory_id"`
	MigrationIDs []string `json:"migration_ids"`
}

// OpenRegistry opens private runtime state and refuses a second process owner
// or an unknown schema. The caller must close it before releasing ownership.
func OpenRegistry(ctx context.Context, requestedDirectory string) (*Registry, error) {
	directory := filepath.Clean(requestedDirectory)
	if !filepath.IsAbs(directory) || directory != requestedDirectory {
		return nil, errors.New("runtime state directory must be a clean absolute path")
	}
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return nil, err
	}
	info, err := os.Lstat(directory)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("runtime state directory must be private and must not be a symlink")
	}
	if err := checkStateOwner(directory); err != nil {
		return nil, err
	}
	lock, err := lockRegistry(filepath.Join(directory, "runtime.lock"))
	if err != nil {
		return nil, err
	}
	r := &Registry{registryState: registryState{lock: lock, directory: directory}}
	defer func() {
		if r.db == nil {
			_ = closeRegistryLock(lock)
		}
	}()
	filename := filepath.Join(directory, "runtime.db")
	file, err := openPrivateFile(filename)
	if err != nil {
		return nil, err
	}
	err = file.Chmod(0o600)
	closeErr := file.Close()
	if err = errors.Join(err, closeErr); err != nil {
		return nil, err
	}
	dsn := url.URL{Scheme: "file", Path: filename}
	parameters := url.Values{}
	for _, pragma := range []string{"foreign_keys(1)", "synchronous(FULL)", "busy_timeout(5000)"} {
		parameters.Add("_pragma", pragma)
	}
	dsn.RawQuery = parameters.Encode()
	db, err := sql.Open("sqlite", dsn.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if err := initialiseRegistry(ctx, db); err != nil {
		_ = db.Close()
		return nil, err
	}
	r.db = db
	pool := zfsPoolName(defaultStoragePool)
	store, err := r.storageRecord(ctx)
	if err != nil {
		_ = db.Close()
		r.db = nil
		return nil, err
	}
	if store != nil {
		pool = store.PoolName
	}
	storage := nativeStorage{directory: directory, runner: runner.ExecRunner{}, pool: pool}
	r.storage = storage
	r.diskHost = nativeDisks{storage: storage}
	r.exportFiles = nativeExportStorage{directory: directory}
	r.identities = nativeIdentities{runner: runner.ExecRunner{}, directory: directory}
	r.launcher = nativeLaunchHost(directory)
	r.snapshots = newSnapshotHost(directory)
	r.restorer = newResumeHost(directory)
	r.memoryFiles = newMemoryCleanupHost(directory)
	r.network = nativeNetworkHost()
	r.networkServices = nativeNetworkServices(directory)
	r.firewall = nativeNetworkFirewall()
	r.resolver = nativeNetworkResolver()
	if err := r.recoverArtifactImports(ctx); err != nil {
		_ = db.Close()
		r.db = nil
		return nil, err
	}
	return r, nil
}

// initialiseRegistry creates the current schema in an empty registry and opens
// one already at it. Every real store reached schema 72 before the upgrade
// chain was removed on 18 November 2026, so an older store is refused rather
// than upgraded.
func initialiseRegistry(ctx context.Context, db *sql.DB) error {
	var version int
	if err := db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if version < 0 || version > registryVersion {
		return fmt.Errorf("unsupported runtime registry schema %d, this build supports %d", version, registryVersion)
	}
	if version != 0 && version < registryFloor {
		return fmt.Errorf("runtime registry schema %d is older than schema %d, the oldest this build opens; it does not upgrade older registries", version, registryFloor)
	}
	if _, err := db.ExecContext(ctx, "PRAGMA journal_mode=WAL"); err != nil {
		return err
	}
	if version == registryVersion {
		return nil
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, registrySchema); err != nil {
		return err
	}
	// The schema already holds every derived guard; this adds the fence for a
	// generation consumer that a later edit of the schema adds without one.
	if err := installGenerationRetirementGuards(ctx, tx); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version=%d", registryVersion)); err != nil {
		return err
	}
	return tx.Commit()
}

func (r *Registry) Close() error {
	// Keep the ownership lock until every database handle has closed.
	return errors.Join(r.db.Close(), closeRegistryLock(r.lock))
}

// RecordInventory records an immutable capture and updates discovery entries
// atomically. Replaying the same capture is harmless. It cannot advance stages.
func (r *Registry) RecordInventory(ctx context.Context, inventory conversion.Inventory, actorUID uint32) (InventoryReceipt, error) {
	if err := validateInventory(inventory); err != nil {
		return InventoryReceipt{}, err
	}
	payload, err := json.Marshal(inventory)
	if err != nil {
		return InventoryReceipt{}, err
	}
	receipt := InventoryReceipt{InventoryID: digest(payload), MigrationIDs: []string{}}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return InventoryReceipt{}, err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `INSERT INTO inventories(id,captured_at,registered_at,actor_uid,payload)
VALUES(?,?,?,?,?) ON CONFLICT(id) DO NOTHING`, receipt.InventoryID, inventory.CapturedAt.Format(time.RFC3339Nano), now, actorUID, payload); err != nil {
		return InventoryReceipt{}, err
	}
	for _, project := range inventory.Projects {
		for _, machine := range project.Machines {
			id := digest([]byte(strings.Join([]string{inventory.Source, inventory.Server.Name, project.Name, machine.UUID}, "\x00")))
			source, err := json.Marshal(machine)
			if err != nil {
				return InventoryReceipt{}, err
			}
			// Later converter stages retain their own evidence. A new discovery
			// must not replace that evidence or move the stage backwards.
			if _, err := tx.ExecContext(ctx, `INSERT INTO migrations
(id,source_host,project,source_uuid,stage,inventory_id,first_seen,last_seen,source)
VALUES(?,?,?,?,'discovered',?,?,?,?) ON CONFLICT(id) DO UPDATE SET
inventory_id=excluded.inventory_id,last_seen=excluded.last_seen,source=excluded.source
WHERE migrations.stage='discovered'`, id, inventory.Server.Name, project.Name, machine.UUID, receipt.InventoryID, now, now, source); err != nil {
				return InventoryReceipt{}, err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO migration_events(migration_id,occurred_at,stage,inventory_id,actor_uid)
VALUES(?,?,'discovered',?,?) ON CONFLICT(migration_id,inventory_id) DO NOTHING`, id, now, receipt.InventoryID, actorUID); err != nil {
				return InventoryReceipt{}, err
			}
			receipt.MigrationIDs = append(receipt.MigrationIDs, id)
		}
	}
	if err := tx.Commit(); err != nil {
		return InventoryReceipt{}, err
	}
	return receipt, nil
}

func validateInventory(inventory conversion.Inventory) error {
	if (inventory.Schema != 1 && inventory.Schema != conversion.InventorySchema) || inventory.Source != "incus-local" || inventory.Server.Name == "" || inventory.CapturedAt.IsZero() {
		return errors.New("inventory requires a supported schema, local source, host identity and capture time")
	}
	if strings.ContainsRune(inventory.Server.Name, '\x00') {
		return errors.New("inventory host identity contains a null byte")
	}
	seen := make(map[string]bool)
	projects := make(map[string]bool)
	for _, project := range inventory.Projects {
		if project.Name == "" || strings.ContainsRune(project.Name, '\x00') || projects[project.Name] {
			return errors.New("inventory contains an empty or duplicate project")
		}
		projects[project.Name] = true
		for _, volume := range project.Volumes {
			if inventory.Schema == 1 && len(volume.Snapshots) != 0 {
				return errors.New("custom-volume snapshots require inventory schema 2")
			}
		}
		for _, machine := range project.Machines {
			key := project.Name + "\x00" + machine.UUID
			if machine.Name == "" || machine.UUID == "" || strings.ContainsRune(machine.UUID, '\x00') || seen[key] {
				return errors.New("inventory contains an unnamed machine or a missing or duplicate source UUID")
			}
			seen[key] = true
		}
	}
	return nil
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func (r *Registry) Migrations(ctx context.Context) ([]Migration, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT id,source_host,project,stage,inventory_id,first_seen,last_seen,source
FROM migrations ORDER BY source_host,project,json_extract(source,'$.name'),id`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	result := []Migration{}
	for rows.Next() {
		var item Migration
		var first, last string
		var source []byte
		if err := rows.Scan(&item.ID, &item.SourceHost, &item.Project, &item.Stage, &item.InventoryID, &first, &last, &source); err != nil {
			return nil, err
		}
		if item.FirstSeen, err = time.Parse(time.RFC3339Nano, first); err != nil {
			return nil, err
		}
		if item.LastSeen, err = time.Parse(time.RFC3339Nano, last); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(source, &item.Source); err != nil {
			return nil, err
		}
		result = append(result, item)
	}
	return result, rows.Err()
}
