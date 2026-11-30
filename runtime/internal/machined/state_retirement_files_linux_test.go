package machined

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Real producer paths, inode checks and unlink effects cover unacknowledged
// mappings separately from the Unix test's process-retirement doubles.
func TestStateRetirementFilesystemCleansOnlyKnownUnacknowledgedMappings(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"partial-copy", "receipt-unacknowledged", "prepare-not-started", "bad-final-copy", "foreign-child", "candidate-replaced"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			r, machine, physical, _, _, _, _ := networkedCanaryRegistry(t)
			defer func() { _ = r.Close() }()
			if _, err := r.StartMachine(t.Context(), machine.ID, strings.Repeat("a", 32), 123); err != nil {
				t.Fatal(err)
			}
			r.snapshots = &snapshotHostDouble{physical: physical}
			saved, err := r.SuspendMachine(t.Context(), machine.ID, strings.Repeat("b", 32), 123)
			if err != nil {
				t.Fatal(err)
			}
			launcher, a, parent := cleanupFilesystemFixture(t)
			a.MachineID, a.ResumeGenerationID = saved.Machine.ID, saved.ID
			a.Plan.MachineID, a.Plan.Spec, a.Plan.Root = saved.Machine.ID, saved.Machine.Spec, saved.Generation.Checkpoint.Root
			pending := MachineResume{ID: strings.Repeat("e", 32), MachineID: a.MachineID, GenerationID: saved.ID, AttemptID: a.ID, Stage: "planned"}
			resources := memoryResources{Attempts: []LaunchAttempt{a}, Resumes: []memoryResumeResource{{pending, a, *saved.Generation}}}
			native := nativeMemoryCleanup{launcher}
			root := filepath.Join(parent, "root/saved")
			partial := filepath.Join(root, ".memory.prepare")
			if kind == "prepare-not-started" {
				if err := os.RemoveAll(parent); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := os.Mkdir(root, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(partial, []byte("owned incomplete mapping"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if kind == "receipt-unacknowledged" {
				if err := os.WriteFile(filepath.Join(parent, "resume-files.json"), []byte("unacknowledged producer receipt"), 0o400); err != nil {
					t.Fatal(err)
				}
			}
			if kind == "bad-final-copy" {
				if err := os.WriteFile(filepath.Join(root, "memory"), []byte("not the immutable generation"), 0o440); err != nil {
					t.Fatal(err)
				}
			}
			if kind == "foreign-child" {
				if err := os.WriteFile(filepath.Join(root, "foreign"), []byte("retain"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			sets, err := native.inspect(t.Context(), resources, nil)
			if kind == "bad-final-copy" || kind == "foreign-child" {
				if err == nil {
					t.Fatal("unknown mapping graph accepted", kind)
				}
				if _, err := os.Stat(partial); err != nil {
					t.Fatal("graph review removed partial evidence", err)
				}
				return
			}
			if err != nil {
				t.Fatal("planned restore producer layout rejected", err)
			}
			// Filesystem-only fixture: unit/cgroup/UID admission is outside this test.
			// Do not supply fictitious units to the native host.
			resources.Attempts = nil
			if kind == "candidate-replaced" {
				if err := os.WriteFile(partial, []byte("changed after review"), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := native.Remove(t.Context(), resources, sets); err == nil {
					t.Fatal("changed candidate deleted")
				}
				if _, err := os.Stat(partial); err != nil {
					t.Fatal("changed candidate lost", err)
				}
				return
			}
			if err := native.Remove(t.Context(), resources, sets); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Lstat(root); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("mapping directory retained or recreated", err)
			}
			if resources.Resumes[0].Resume.Files != nil {
				t.Fatal("cleanup invented a successful mapping manifest")
			}
			if err := native.Remove(t.Context(), resources, sets); err != nil {
				t.Fatal("lost reply did not recover", err)
			}
		})
	}
}
