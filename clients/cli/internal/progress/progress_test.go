package progress

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestProgressStoreIsAtomicPrivateAndValidated(t *testing.T) {
	store := Store{Dir: t.TempDir()}
	state := State{Machine: "int-1", Operation: "create", Stage: "cloning snapshot", Started: time.Now().Add(-time.Second), Running: true}
	if err := store.Write(state); err != nil {
		t.Fatal(err)
	}
	found, err := store.Read("int-1")
	if err != nil || found.Stage != state.Stage || found.Elapsed == "" {
		t.Fatalf("state=%+v err=%v", found, err)
	}
	info, err := os.Stat(filepath.Join(store.Dir, "int-1.json"))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("mode=%v err=%v", info, err)
	}
	state.Running = false
	state.Stage = "failed"
	state.Failure = "SW_MACHINE_PROVISION_FAILED"
	if err = store.Write(state); err != nil {
		t.Fatal(err)
	}
	found, err = store.Read("int-1")
	if err != nil || found.Running || found.Failure != state.Failure {
		t.Fatalf("state=%+v err=%v", found, err)
	}
	state.Machine = "../escape"
	if err = store.Write(state); err == nil {
		t.Fatal("invalid progress name accepted")
	}
	if err = store.Remove("int-1"); err != nil {
		t.Fatal(err)
	}
	if _, err = store.Read("int-1"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a removed record reads back: %v", err)
	}
	if err = store.Remove("int-1"); err != nil {
		t.Fatalf("removing a forgotten record: %v", err)
	}
	if err = store.Remove("../escape"); err == nil {
		t.Fatal("invalid progress name removed")
	}
}
