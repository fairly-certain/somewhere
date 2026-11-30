package machined

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"golang.org/x/sys/unix"
)

func nativeStorageFixture(t *testing.T) (nativeStorage, StoragePool, string) {
	t.Helper()
	directory := artifactRuntimeDirectory(t)
	native := nativeStorage{directory: directory, runner: &runner.Fake{}}
	root, err := native.openRoot(true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	store := StoragePool{ID: strings.Repeat("a", 32), Request: StorageRequest{CapacityGiB: 16, StateQuotaGiB: 8}, Stage: "backing-ready"}
	path, err := native.backingPath(store)
	if err != nil {
		t.Fatal(err)
	}
	file, err := root.OpenFile(filepath.Base(path), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	// Sparse regular test data only. No pool/device is created by this fixture.
	if err := file.Truncate(16 << 30); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	store.Backing, err = backingIdentity(file)
	if err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	return native, store, path
}

func poolListFixture(guid string) runner.FakeResult {
	return poolListFixtureWithAutoTrim(guid, "on")
}
func poolListFixtureWithAutoTrim(guid, autoTrim string) runner.FakeResult {
	return runner.FakeResult{Result: runner.Result{Stdout: []byte("forge\t" + guid + "\t17179869184\t4194304\t17175674880\tONLINE\t" + autoTrim + "\n")}}
}
func poolPropertiesFixture(owner, source string) runner.FakeResult {
	return runner.FakeResult{Result: runner.Result{Stdout: []byte(storageOwnerProperty + "\t" + owner + "\t" + source + "\ncanmount\toff\tlocal\nmountpoint\tnone\tlocal\ncompression\tlz4\tlocal\nsync\tstandard\tlocal\nexec\toff\tlocal\nsetuid\toff\tlocal\ndevices\toff\tlocal\nreadonly\toff\tlocal\n")}}
}
func poolTopologyFixture(path string, extra bool) runner.FakeResult {
	status := "  pool: forge\n state: ONLINE\nconfig:\n\n\tNAME STATE READ WRITE CKSUM\n\tforge ONLINE 0 0 0\n\t  " + path + " ONLINE 0 0 0\n"
	if extra {
		status += "\t  /unrelated/device ONLINE 0 0 0\n"
	}
	status += "\nerrors: No known data errors\n"
	return runner.FakeResult{Result: runner.Result{Stdout: []byte(status)}}
}

// libzfs 2.2 resolves -L names through a 64-byte buffer. A non-root
// observer unable to traverse the private directory misses this branch.
type resolvingPoolCLI struct {
	*runner.Fake
	path               string
	ambientFollowLinks bool
}

func (r resolvingPoolCLI) Run(ctx context.Context, command runner.Command) (runner.Result, error) {
	result, err := r.Fake.Run(ctx, command)
	if err == nil && command.Name == "/usr/sbin/zpool" && command.Args[0] == "status" {
		path := r.path
		if slices.Contains(command.Args, "-L") || r.ambientFollowLinks && !slices.Contains(command.UnsetEnv, "ZPOOL_VDEV_NAME_FOLLOW_LINKS") {
			path = path[:63]
		}
		result.Stdout = poolTopologyFixture(path, false).Result.Stdout
	}
	return result, err
}

func TestNativePoolObservesCompleteConfiguredPathWithResolvingLibZFS(t *testing.T) {
	t.Parallel()
	for _, ambient := range []bool{false, true} {
		native, store, path := nativeStorageFixture(t)
		if len(path) <= 63 {
			t.Fatal("regression requires a path beyond libzfs's resolution buffer")
		}
		fake := &runner.Fake{Responses: []runner.FakeResult{poolListFixture("101"), poolPropertiesFixture(store.ID, "local"), {}}}
		native.runner = resolvingPoolCLI{Fake: fake, path: path, ambientFollowLinks: ambient}
		observed, err := native.Observe(t.Context(), store)
		if err != nil || observed.GUID != "101" {
			t.Fatal("root observation truncated the registered backing path", ambient, observed, err)
		}
	}
}

func TestNativePoolCommandBoundaryUsesOnlyRecordedFileAndIdentity(t *testing.T) {
	t.Parallel()
	for _, scenario := range []string{"create", "create-beside-forge", "known-import", "interrupted-create"} {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()
			native, store, path := nativeStorageFixture(t)
			responses := []runner.FakeResult{{}}
			pool, observationResult, topology := "forge", poolListFixture("101"), poolTopologyFixture(path, false)
			if scenario == "create-beside-forge" {
				pool = "somewhere"
				native.pool, store.PoolName = "somewhere", "somewhere"
				responses[0] = poolListFixture("102")
				observationResult.Result.Stdout = append(append([]byte(nil), responses[0].Result.Stdout...), []byte(strings.Replace(string(observationResult.Result.Stdout), "forge\t", "somewhere\t", 1))...)
				topology.Result.Stdout = []byte(strings.ReplaceAll(string(topology.Result.Stdout), "forge", "somewhere"))
			}
			mutation := 1
			switch scenario {
			case "create", "create-beside-forge":
				responses = append(responses, runner.FakeResult{})
			case "known-import":
				store.GUID = "101"
				responses = append(responses, runner.FakeResult{})
			case "interrupted-create":
				responses = append(responses, runner.FakeResult{Err: errors.New("labels already committed")}, runner.FakeResult{})
			}
			responses = append(responses, observationResult, poolPropertiesFixture(store.ID, "local"), topology)
			fake := &runner.Fake{Responses: responses}
			native.runner = fake
			observation, err := native.EnsurePool(t.Context(), store)
			if err != nil || observation.GUID != "101" || observation.SizeBytes != 16<<30 {
				t.Fatalf("native command contract: %+v, %v", observation, err)
			}
			calls, _ := fake.Snapshot()
			var want []string
			switch scenario {
			case "create", "create-beside-forge", "interrupted-create":
				want = []string{"create", "-m", "none", "-o", "cachefile=none", "-o", "ashift=12", "-o", "autotrim=on", "-O", storageOwnerProperty + "=" + store.ID, "-O", "canmount=off", "-O", "compression=lz4", "-O", "sync=standard", "-O", "exec=off", "-O", "setuid=off", "-O", "devices=off", "-O", "readonly=off", pool, path}
			case "known-import":
				want = []string{"import", "-N", "-o", "cachefile=none", "-d", path, "101"}
			}
			if calls[mutation].Name != "/usr/sbin/zpool" || !reflect.DeepEqual(calls[mutation].Args, want) {
				t.Fatalf("unsafe pool command: %+v", calls[mutation])
			}
			if scenario == "interrupted-create" {
				if !reflect.DeepEqual(calls[2].Args, []string{"import", "-N", "-o", "cachefile=none", "-d", path, "forge"}) {
					t.Fatalf("recovery widened its import scope: %+v", calls[2])
				}
			}
		})
	}
}

func TestNativePoolObservationRejectsForeignOwnershipAndTopology(t *testing.T) {
	t.Parallel()
	for _, scenario := range []string{"foreign-owner", "inherited-marker", "extra-vdev", "different-guid"} {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()
			native, store, path := nativeStorageFixture(t)
			owner, source := store.ID, "local"
			switch scenario {
			case "foreign-owner":
				owner = strings.Repeat("b", 32)
			case "inherited-marker":
				source = "inherited from other"
			case "different-guid":
				store.GUID = "999"
			}
			fake := &runner.Fake{Responses: []runner.FakeResult{poolListFixture("101"), poolPropertiesFixture(owner, source), poolTopologyFixture(path, scenario == "extra-vdev")}}
			native.runner = fake
			if _, err := native.Observe(t.Context(), store); err == nil {
				t.Fatal("unregistered pool configuration was accepted")
			}
			calls, _ := fake.Snapshot()
			for _, call := range calls {
				if call.Args[0] != "list" && call.Args[0] != "get" && call.Args[0] != "status" {
					t.Fatalf("passive observation mutated a pool: %+v", call)
				}
			}
		})
	}
	directory := artifactRuntimeDirectory(t)
	fake := &runner.Fake{Responses: []runner.FakeResult{poolListFixture("999")}}
	native := nativeStorage{directory: directory, runner: fake}
	if _, err := native.Backing(t.Context(), StoragePool{ID: strings.Repeat("a", 32), Request: StorageRequest{CapacityGiB: 16, StateQuotaGiB: 8}}); err == nil {
		t.Fatal("existing unrelated pool was adopted")
	}
	if _, err := os.Lstat(filepath.Join(directory, "storage")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("foreign pool setup created backing storage: %v", err)
	}
}

func TestNativeBackingRefusesLinksSpecialFilesAndUnrecognisedBytes(t *testing.T) {
	t.Parallel()
	for _, scenario := range []string{"symlink", "hardlink", "fifo", "public", "partial"} {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()
			directory := artifactRuntimeDirectory(t)
			root, err := os.OpenRoot(directory)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = root.Close() })
			marker := []byte("retain this data")
			other := filepath.Join(directory, "unrelated")
			if err := os.WriteFile(other, marker, 0o600); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(directory, "candidate")
			switch scenario {
			case "symlink":
				err = os.Symlink(other, path)
			case "hardlink":
				err = os.Link(other, path)
			case "fifo":
				err = unix.Mkfifo(path, 0o600)
			case "public":
				err = os.WriteFile(path, marker, 0o644)
			case "partial":
				err = os.WriteFile(path, marker, 0o600)
			}
			if err != nil {
				t.Fatal(err)
			}
			_, err = prepareStorageBacking(t.Context(), root, "candidate", StoragePool{Request: StorageRequest{CapacityGiB: 16, StateQuotaGiB: 8}})
			if err == nil {
				t.Fatal("unrecognised backing data was accepted or truncated")
			}
			data, err := os.ReadFile(other)
			if err != nil || string(data) != string(marker) {
				t.Fatalf("unrelated data changed: %q, %v", data, err)
			}
		})
	}
	native, store, path := nativeStorageFixture(t)
	root, err := native.openRoot(false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	replacement, err := root.OpenFile("replacement", os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := replacement.Truncate(16 << 30); err != nil {
		_ = replacement.Close()
		t.Fatal(err)
	}
	if err := replacement.Close(); err != nil {
		t.Fatal(err)
	}
	if err := root.Rename("replacement", filepath.Base(path)); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyStorageBacking(root, filepath.Base(path), store.Backing); err == nil {
		t.Fatal("replaced backing inode was accepted")
	}
	if _, err := prepareStorageBacking(context.Background(), root, filepath.Base(path), store); err == nil {
		t.Fatal("replaced backing inode was rebound automatically")
	}
}

func TestNativeBackingPublishesPrivateSparseIdentityAndMountRequiresZFS(t *testing.T) {
	t.Parallel()
	directory := artifactRuntimeDirectory(t)
	available, err := storageAvailable(directory)
	if err != nil {
		t.Fatal(err)
	}
	if available < 80<<30 {
		t.Skip("native sparse backing creation requires its configured 64 GiB host reserve")
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	store := StoragePool{Request: StorageRequest{CapacityGiB: 16, StateQuotaGiB: 8}}
	identity, err := prepareStorageBacking(t.Context(), root, "candidate", store)
	if err != nil || identity.Inode == 0 || identity.Bytes != 16<<30 {
		t.Fatalf("backing identity: %+v, %v", identity, err)
	}
	store.Backing = identity
	again, err := prepareStorageBacking(t.Context(), root, "candidate", store)
	if err != nil || again != identity {
		t.Fatalf("idempotent backing check changed identity: %+v, %v", again, err)
	}
	var stat unix.Stat_t
	if err := unix.Stat(filepath.Join(directory, "candidate"), &stat); err != nil || stat.Mode&0o777 != 0o600 || stat.Blocks*512 >= stat.Size/2 {
		t.Fatalf("backing is not private sparse data: %+v, %v", stat, err)
	}
	if err := verifyStorageMountpoint(directory, "forge/states"); err == nil {
		t.Fatal("ordinary directory accepted as an owned ZFS mount")
	}
	for _, name := range []string{"storage", "states"} {
		if err := os.Mkdir(filepath.Join(directory, name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(directory, "states/keep"), []byte("preserve"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := emptyStorageMountpoint(root); err == nil {
		t.Fatal("existing files would be hidden by the state mount")
	}
}

func TestNativePoolObservesAutoTrimOffWithoutMutatingExistingPool(t *testing.T) {
	t.Parallel()
	native, store, path := nativeStorageFixture(t)
	store.GUID = "101"
	fake := &runner.Fake{Responses: []runner.FakeResult{
		poolListFixtureWithAutoTrim("101", "off"),
		poolPropertiesFixture(store.ID, "local"),
		poolTopologyFixture(path, false),
	}}
	native.runner = fake
	observed, err := native.Observe(t.Context(), store)
	if err != nil {
		t.Fatalf("observe existing pool with autotrim=off: %v", err)
	}
	if observed.AutoTrim != "off" {
		t.Fatalf("expected autotrim=off, got %+v", observed)
	}
	calls, _ := fake.Snapshot()
	for _, call := range calls {
		if call.Name == "/usr/sbin/zpool" && len(call.Args) > 0 && (call.Args[0] == "set" || call.Args[0] == "trim") {
			t.Fatalf("Observe must not mutate existing pool: %+v", call)
		}
	}
}
