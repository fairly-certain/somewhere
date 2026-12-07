// Package machined owns Forge's Linux host runtime and its durable records.
// Clients use the local protocol rather than opening the registry themselves.
package machined

import (
	"context"
	"crypto/sha256"
	"database/sql"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"sync"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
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

// OpenRegistry opens private runtime state and refuses a second process owner
// or an unknown schema. The caller must close it before releasing ownership.
func OpenRegistry(ctx context.Context, requestedDirectory string) (*Registry, error) {
	directory := filepath.Clean(requestedDirectory)
	if !filepath.IsAbs(directory) || directory != requestedDirectory {
		return nil, errors.New("runtime state directory must be a clean absolute path")
	}
	if err := os.MkdirAll(directory, 0o700); err != nil { // #nosec G703 -- directory must be a clean absolute path, checked above.
		return nil, err
	}
	info, err := os.Lstat(directory) // #nosec G703 -- directory must be a clean absolute path, checked above.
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

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
