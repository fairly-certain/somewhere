package forward

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

func TestOwnedLoopbackForwardLifecycle(t *testing.T) {
	fake := &runner.Fake{}
	manager := Manager{Runner: fake, Dir: t.TempDir()}
	session := Session{Host: "lab", Machine: "firecracker/int-123", Address: "10.232.1.5", Ports: Defaults()}
	result, err := manager.Start(context.Background(), session)
	if err != nil || !result.Running {
		t.Fatalf("start=%+v %v", result, err)
	}
	calls, _ := fake.Snapshot()
	for _, value := range []string{"-M", "ExitOnForwardFailure=yes", "127.0.0.1:38080:10.232.1.5:8080", "127.0.0.1:35432:10.232.1.5:5432"} {
		if !slices.Contains(calls[0].Args, value) {
			t.Fatalf("missing %s: %+v", value, calls[0])
		}
	}
	_, state := manager.paths(session.Host, session.Machine)
	info, err := os.Stat(state)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("state mode: %v %v", info, err)
	}
	if _, err = manager.Start(context.Background(), session); err != nil {
		t.Fatal(err)
	}
	changed := session
	changed.Ports = []Port{{Local: 39999, Guest: 8080}}
	if _, err = manager.Start(context.Background(), changed); err == nil {
		t.Fatal("changed running forwards were replaced")
	}
	result, err = manager.Stop(context.Background(), session.Host, session.Machine)
	if err != nil || result.Running {
		t.Fatalf("stop=%+v %v", result, err)
	}
	calls, _ = fake.Snapshot()
	exits := 0
	for _, call := range calls {
		if slices.Contains(call.Args, "exit") {
			exits++
		}
		if call.Name != "ssh" {
			t.Fatalf("unexpected process control: %s", call.Name)
		}
	}
	if exits != 1 {
		t.Fatalf("exits=%d", exits)
	}
	before := len(calls)
	if _, err = manager.Stop(context.Background(), session.Host, session.Machine); err != nil {
		t.Fatal(err)
	}
	calls, _ = fake.Snapshot()
	if len(calls) != before {
		t.Fatal("stop touched an unowned process")
	}
}
func TestForwardRejectsUnsafeInputBeforeSSH(t *testing.T) {
	for _, scenario := range []Session{
		{Host: "-bad", Machine: "int-1", Address: "10.1.1.1", Ports: Defaults()},
		{Host: "lab", Machine: "../escape", Address: "10.1.1.1", Ports: Defaults()},
		{Host: "lab", Machine: "int-1", Address: "qa.example.test", Ports: Defaults()},
		{Host: "lab", Machine: "int-1", Address: "10.1.1.1", Ports: []Port{{Local: 80, Guest: 5432}}},
		{Host: "lab", Machine: "int-1", Address: "10.1.1.1", Ports: []Port{{Local: 39000, Guest: 80}, {Local: 39000, Guest: 81}}},
	} {
		fake := &runner.Fake{}
		manager := Manager{Runner: fake, Dir: t.TempDir()}
		if _, err := manager.Start(context.Background(), scenario); err == nil {
			t.Fatal("unsafe session accepted")
		}
		calls, _ := fake.Snapshot()
		if len(calls) != 0 {
			t.Fatalf("unsafe session reached SSH: %+v", calls)
		}
	}
}
func TestForwardFailureDoesNotRecordSession(t *testing.T) {
	fake := &runner.Fake{Responses: []runner.FakeResult{{Err: errors.New("address already in use")}}}
	manager := Manager{Runner: fake, Dir: t.TempDir()}
	_, err := manager.Start(context.Background(), Session{Host: "lab", Machine: "int-1", Address: "10.1.1.1", Ports: Defaults()})
	if err == nil || !strings.Contains(err.Error(), "port conflicts") {
		t.Fatalf("err=%v", err)
	}
	status, err := manager.Status(context.Background(), "lab", "int-1")
	if err != nil || status.Running {
		t.Fatalf("status=%+v err=%v", status, err)
	}
}

// TestStatusNeverReadsAPartialSession: Status reads the session file without
// the lock, so a save racing it must replace the file whole.
func TestStatusNeverReadsAPartialSession(t *testing.T) {
	manager := Manager{Runner: &runner.Fake{}, Dir: t.TempDir()}
	session := Session{Host: "lab", Machine: "firecracker/int-123", Address: "10.232.1.5", Ports: Defaults(), Running: true}
	_, state := manager.paths(session.Host, session.Machine)
	if err := saveSession(state, session); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	var group sync.WaitGroup
	group.Go(func() {
		for {
			select {
			case <-done:
				return
			default:
				_ = saveSession(state, session)
			}
		}
	})
	for range 3000 {
		if _, err := manager.Status(context.Background(), session.Host, session.Machine); err != nil {
			close(done)
			group.Wait()
			t.Fatalf("Status saw a partial session file: %v", err)
		}
	}
	close(done)
	group.Wait()
	entries, err := os.ReadDir(manager.Dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("state directory holds %v (err %v), want only the session file", entries, err)
	}
}
