package machined

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestExitReceiptPublicationIsAtomicAndCannotReplaceAnotherOutcome(t *testing.T) {
	t.Parallel()
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	first := ExitStatus{AttemptID: strings.Repeat("a", 32), MachineID: strings.Repeat("b", 32), HostBootID: "11111111-2222-3333-4444-555555555555", InvocationID: strings.Repeat("c", 32), Available: true, Result: "success", Code: "exited", Status: "0"}
	for _, invalid := range []struct{ code, status, result string }{
		{"exited", "999", "success"}, {"exited", "00", "success"},
		{"", "0", "success"}, {"exited", "0", "success\nprivate=value"},
	} {
		item := first
		item.Code, item.Status, item.Result = invalid.code, invalid.status, invalid.result
		if err := publishExitStatus(root, item); err == nil {
			t.Fatal("published malformed systemd outcome", invalid)
		}
	}
	second := first
	second.Result, second.Code, second.Status = "signal", "killed", "KILL"
	var successes atomic.Int32
	var workers sync.WaitGroup
	for _, item := range []ExitStatus{first, second} {
		workers.Go(func() {
			if err := publishExitStatus(root, item); err == nil {
				successes.Add(1)
			}
		})
	}
	workers.Wait()
	if successes.Load() != 1 {
		t.Fatal("conflicting outcome publication did not have one winner", successes.Load())
	}
	before, err := root.ReadFile("exit.json")
	if err != nil {
		t.Fatal(err)
	}
	var winner ExitStatus
	if err := json.Unmarshal(before, &winner); err != nil {
		t.Fatal(err)
	}
	for _, item := range []ExitStatus{first, second} {
		err := publishExitStatus(root, item)
		if item == winner && err != nil {
			t.Fatal("identical outcome retry failed", err)
		}
		if item != winner && err == nil {
			t.Fatal("conflicting outcome retry succeeded")
		}
	}
	after, err := root.ReadFile("exit.json")
	if err != nil || string(after) != string(before) {
		t.Fatal("retry replaced the original exit outcome", err)
	}
	file, err := openBootFile(root, "exit.json", 0o400)
	if err != nil {
		t.Fatal("published outcome lost its private immutable mode", err)
	}
	_ = file.Close()
}

// The reader, SQLite journal and protected Unix route are real. No systemd
// observation or VMM probe may substitute for or rewrite the retained receipt.
func TestExitReceiptUnixReadSurvivesMissingUnitAndRejectsForeignEvidence(t *testing.T) {
	r, machine, host, _, directory := canaryRegistry(t)
	defer func() { _ = r.Close() }()
	a, err := r.StartBootstrapCanary(t.Context(), machine.ID, strings.Repeat("a", 32), 123, false)
	if err != nil {
		t.Fatal(err)
	}
	parent := filepath.Join(directory, "j", "firecracker", a.ID)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := prepareBootInvocation(directory, a); err != nil {
		t.Fatal(err)
	}
	root, err := openBootDirectory(directory, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	item := ExitStatus{AttemptID: a.ID, MachineID: machine.ID, Available: true, HostBootID: a.HostBootID, InvocationID: a.Process.InvocationID, Result: "success", Code: "exited", Status: "0"}
	if err := publishExitStatus(root, item); err != nil {
		t.Fatal(err)
	}
	before, err := r.Launches(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	observations := host.observations
	r.launcher = nativeLauncher{directory: directory}
	client := registryTestClient(t, r)
	defer client.Close()
	read, err := client.ExitStatus(t.Context(), a.ID)
	if err != nil || read != item {
		t.Fatal("lost outcome after native unit evidence was unavailable", read, err)
	}
	after, err := r.Launches(t.Context())
	if err != nil || !reflect.DeepEqual(before, after) || host.observations != observations {
		t.Fatal("exit read probed a process or mutated its journal", err)
	}
	if err := root.Remove("exit.json"); err != nil {
		t.Fatal(err)
	}
	read, err = client.ExitStatus(t.Context(), a.ID)
	if err != nil || read.Available || read.Code != "" || read.Status != "" {
		t.Fatal("missing receipt fabricated successful exit", read, err)
	}
	foreign := item
	foreign.InvocationID = strings.Repeat("f", 32)
	if err := publishExitStatus(root, foreign); err != nil {
		t.Fatal(err)
	}
	if _, err := client.ExitStatus(t.Context(), a.ID); err == nil {
		t.Fatal("accepted a different unit invocation's outcome")
	}
	if err := root.Remove("exit.json"); err != nil {
		t.Fatal(err)
	}
	if err := publishExitStatus(root, item); err != nil {
		t.Fatal(err)
	}
	if err := root.Chmod("exit.json", 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := client.ExitStatus(t.Context(), a.ID); err == nil {
		t.Fatal("accepted mutable exit evidence")
	}
	if err := root.Remove("exit.json"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("launch.json", filepath.Join(parent, "exit.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := client.ExitStatus(t.Context(), a.ID); err == nil {
		t.Fatal("followed a redirected receipt")
	}
	a.Plan.Unit = strings.ReplaceAll(a.Plan.Unit, "ExecStopPost=", "X-Legacy-No-Exit-Capture=")
	if err := r.saveLaunch(t.Context(), a, false); err != nil {
		t.Fatal(err)
	}
	read, err = client.ExitStatus(t.Context(), a.ID)
	if err != nil || read.Available {
		t.Fatal("legacy unit gained an exit outcome from an unrelated file", read, err)
	}
}
