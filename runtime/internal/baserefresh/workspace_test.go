package baserefresh

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/runtime/internal/gateway"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
)

func fixtureIntent(t *testing.T, directory, id string) intent {
	t.Helper()
	companion := filepath.Join(directory, "producer")
	if err := os.WriteFile(companion, []byte("original declared component producer\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sha, err := companionDigest(companion)
	if err != nil {
		t.Fatal(err)
	}
	return intent{Schema: 1, ID: id, ExpectedPublication: strings.Repeat("a", 32), Settings: Settings{
		Socket: filepath.Join(directory, "runtime.sock"), GitLabURL: "ssh://git@git.example.test", Companion: companion, CompanionSHA256: sha,
		Builder: machined.MachineSpec{Name: "fc-base-" + id[:12], CPUs: 2, MemoryMiB: 1024, DiskGiB: 8, ImageSHA256: strings.Repeat("b", 64), KernelSHA256: strings.Repeat("c", 64), VMMSHA256: strings.Repeat("d", 64)},
		Data:    []machined.BuilderStorageDisk{{Key: "database", CapacityBytes: 1 << 30}, {Key: "containers", CapacityBytes: 1 << 30}},
		Guest:   map[string]string{"database.qa_host": "original-qa.example.test"}, Gateway: gateway.Config{BridgeAddress: "192.0.2.1"},
	}}
}

func TestWorkspaceKeepsFrozenProducerAndRecoversInterruptedMetadata(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("ordinary host account required")
	}
	directory := t.TempDir()
	path := filepath.Join(directory, "workflow")
	w, err := openWorkspace(path)
	if err != nil {
		t.Fatal(err)
	}
	original := fixtureIntent(t, directory, strings.Repeat("1", 32))
	if err := w.create(original); err != nil {
		w.close()
		t.Fatal(err)
	}
	if other, err := openWorkspace(path); err == nil {
		other.close()
		w.close()
		t.Fatal("second worker acquired an owned workflow")
	}
	original.Settings.Guest["database.qa_host"] = "changed-current-qa.example.test"
	original.Settings.Data[0].CapacityBytes = 10 << 30
	if err := os.WriteFile(original.Settings.Companion, []byte("changed host executable\n"), 0o600); err != nil {
		w.close()
		t.Fatal(err)
	}
	if w.intent.Settings.Guest["database.qa_host"] != "original-qa.example.test" || w.intent.Settings.Data[0].CapacityBytes != 1<<30 {
		w.close()
		t.Fatal("caller configuration mutated a frozen running operation")
	}
	if sha, err := companionDigest(w.intent.Settings.Companion); err != nil || sha != w.intent.Settings.CompanionSHA256 {
		w.close()
		t.Fatal("producer was not independently retained", err)
	}
	if err := w.step(t.Context(), "source", func() error { return nil }); err != nil {
		w.close()
		t.Fatal(err)
	}
	// Simulate death during a later atomic progress write. The acknowledged
	// final document must remain authoritative and owned scratch is recoverable.
	if err := os.WriteFile(w.directory(".pending-progress.json"), []byte("partial"), 0o600); err != nil {
		w.close()
		t.Fatal(err)
	}
	w.close()
	w, err = openWorkspace(path)
	if err != nil {
		t.Fatal(err)
	}
	defer w.close()
	created := false
	if err := w.selectOperation(t.Context(), Options{}, func(context.Context, machined.BaseVerificationGate) (intent, error) {
		created = true
		return intent{}, errors.New("current head and settings must not be reread")
	}); err != nil || created || !w.progress.Done["source"] {
		t.Fatal("unfinished operation did not resume original acknowledgement", err)
	}
	if err := w.step(t.Context(), "storage", func() error { return nil }); err != nil {
		t.Fatal("owned interrupted scratch was not recovered", err)
	}
	if _, err := os.Lstat(w.directory(".pending-progress.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("scratch remained after committed progress", err)
	}
}

func TestWorkspaceRefusesReboundMetadataBeforeWork(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("ordinary host account required")
	}
	for _, failure := range []string{"symlink", "hardlink", "mode", "intent"} {
		t.Run(failure, func(t *testing.T) {
			directory := t.TempDir()
			path := filepath.Join(directory, "workflow")
			w, err := openWorkspace(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := w.create(fixtureIntent(t, directory, strings.Repeat("2", 32))); err != nil {
				w.close()
				t.Fatal(err)
			}
			progressPath := w.directory("progress.json")
			intentPath := w.directory("intent.json")
			w.close()
			raw, err := os.ReadFile(progressPath)
			if err != nil {
				t.Fatal(err)
			}
			switch failure {
			case "symlink":
				copyPath := filepath.Join(filepath.Dir(progressPath), "copy.json")
				if err := os.WriteFile(copyPath, raw, 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(progressPath); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("copy.json", progressPath); err != nil {
					t.Fatal(err)
				}
			case "hardlink":
				if err := os.Link(progressPath, progressPath+".linked"); err != nil {
					t.Fatal(err)
				}
			case "mode":
				if err := os.Chmod(progressPath, 0o644); err != nil {
					t.Fatal(err)
				}
			case "intent":
				if err := os.Chmod(intentPath, 0o600); err != nil {
					t.Fatal(err)
				}
				raw, err := os.ReadFile(intentPath)
				if err != nil {
					t.Fatal(err)
				}
				raw = []byte(strings.ReplaceAll(string(raw), "original-qa.example.test", "rebound-qa.example.test"))
				if err := os.WriteFile(intentPath, raw, 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(intentPath, 0o400); err != nil {
					t.Fatal(err)
				}
			}
			w, err = openWorkspace(path)
			if err != nil {
				t.Fatal(err)
			}
			defer w.close()
			called := false
			err = w.selectOperation(t.Context(), Options{}, func(context.Context, machined.BaseVerificationGate) (intent, error) {
				called = true
				return intent{}, nil
			})
			if err == nil || called {
				t.Fatal("rebound metadata reached creation", err)
			}
		})
	}
}

func TestExplicitNewOperationRetainsPriorWorkAndDryRunDoesNotWrite(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("ordinary host account required")
	}
	directory := t.TempDir()
	path := filepath.Join(directory, "workflow")
	first := fixtureIntent(t, directory, strings.Repeat("6", 32))
	service := Service{directory: path, create: func(context.Context, machined.BaseVerificationGate) (intent, error) { return first, nil },
		work: func(*workspace) applicationWork { t.Fatal("dry run constructed runtime work"); return nil }}
	preview, err := service.Run(t.Context(), Options{DryRun: true})
	if err != nil || !preview.DryRun || preview.Plan == nil || preview.Plan.Builder.CPUs != 2 || preview.ExpectedPublicationID != strings.Repeat("a", 32) {
		t.Fatal("dry run omitted the proposed frozen inputs", preview, err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("dry run created workflow state", err)
	}
	w, err := openWorkspace(path)
	if err != nil {
		t.Fatal(err)
	}
	defer w.close()
	if err := w.create(first); err != nil {
		t.Fatal(err)
	}
	oldIntent, oldProducer := w.directory("intent.json"), w.directory("companion")
	second := fixtureIntent(t, directory, strings.Repeat("7", 32))
	second.Settings.Builder.CPUs = 4
	if err := w.selectOperation(t.Context(), Options{NewOperation: true}, func(context.Context, machined.BaseVerificationGate) (intent, error) { return second, nil }); err != nil {
		t.Fatal(err)
	}
	if w.intent.ID != second.ID || w.intent.Settings.Builder.CPUs != 4 || len(w.progress.Done) != 0 {
		t.Fatal("new operation reused the previous intent")
	}
	for _, path := range []string{oldIntent, oldProducer} {
		if _, err := os.Stat(path); err != nil {
			t.Fatal("new operation removed prior recovery evidence", path, err)
		}
	}
}

func TestCodeOnlyInvocationCannotResumeAQADataOperation(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "refresh")
	w, err := openWorkspace(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.create(fixtureIntent(t, directory, strings.Repeat("5", 32))); err != nil {
		t.Fatal(err)
	}
	w.close()
	service := Service{directory: path, policy: "reuse", work: func(*workspace) applicationWork {
		t.Fatal("code-only invocation reached the QA-capable workflow")
		return nil
	}}
	if _, err := service.Run(t.Context(), Options{Resume: true}); err == nil {
		t.Fatal("QA operation resumed without explicit data policy")
	}
}
