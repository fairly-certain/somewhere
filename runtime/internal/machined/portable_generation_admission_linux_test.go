package machined

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestCompleteExportRefusesInvalidOrUnsafeSourcesBeforeCopying(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"space", "missing-snapshot", "unclean-root", "old-runtime", "foreign-fields"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			r, _, g, host, bundles, directory := generationExportFixture(t)
			defer func() { _ = r.Close() }()
			client := registryTestClient(t, r)
			defer client.Close()
			switch kind {
			case "space":
				bundles.space = 64<<30 - 1
			case "missing-snapshot":
				delete(host.storageSnapshots, g.Snapshots[2].ID)
				host.hook = func(string, int, PortableExport) error {
					t.Error("missing snapshot reached reader preparation")
					return ErrPortableExport
				}
			case "unclean-root":
				host.unclean = true
			case "old-runtime":
				client.http.Transport = runtimeResponseTransport{base: client.http.Transport, change: func(q *http.Request, response *http.Response) error {
					if q.URL.Path != "/v1/status" {
						return nil
					}
					var status Status
					if err := json.NewDecoder(response.Body).Decode(&status); err != nil {
						return err
					}
					var allowed []string
					for _, c := range status.Capabilities {
						if c != portableGenerationExportCapability {
							allowed = append(allowed, c)
						}
					}
					status.Capabilities = allowed
					return replaceRuntimeResponse(response, status)
				}}
			}
			if kind == "foreign-fields" {
				q, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://forge/v1/disk-generations/"+g.ID+"/portable-exports", strings.NewReader(`{"request_id":"`+strings.Repeat("e", 32)+`","path":"/dev/foreign"}`))
				if err != nil {
					t.Fatal(err)
				}
				q.Header.Set(protocolHeader, "1")
				response, err := client.http.Do(q)
				if err != nil {
					t.Fatal(err)
				}
				_, _ = io.Copy(io.Discard, response.Body)
				_ = response.Body.Close()
				if response.StatusCode < 400 {
					t.Fatal("complete export accepted an arbitrary host path")
				}
			} else if _, err := client.ExportDiskGeneration(t.Context(), g.ID, strings.Repeat("e", 32)); err == nil {
				t.Fatal("unsafe complete source reached export", kind)
			}
			if len(host.copies) != 0 {
				t.Fatal("unsafe source reached a raw copy", host.copies)
			}
			items, err := client.PortableExports(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if kind == "unclean-root" {
				if len(items) != 1 || items[0].Stage != "preparing" || len(host.creates) != 1 || items[0].VolumeCopies[0].ScratchGUID == "" || items[0].VolumeCopies[0].Filesystem != nil || items[0].Archive != nil {
					t.Fatal("unclean root lost its retained reader or invented clean proof", items)
				}
			} else if len(items) != 0 || len(host.creates) != 0 || bundles.calls != 0 {
				t.Fatal("refused admission followed intent or physical effects", len(items), host.creates, bundles.calls)
			} else if _, err := os.Stat(filepath.Join(directory, "exports")); !os.IsNotExist(err) {
				t.Fatal("refused admission created staging", err)
			}
		})
	}
}

func TestSuspensionOwnedDisksCannotBecomeAColdDiskOnlyArchive(t *testing.T) {
	t.Parallel()
	r, machine, disks, _, _ := diskGenerationFixture(t)
	defer func() { _ = r.Close() }()
	r.snapshots = &snapshotHostDouble{physical: r.launcher.(*launchHostDouble)}
	if _, err := r.StartMachine(t.Context(), machine.ID, strings.Repeat("8", 32), 123); err != nil {
		t.Fatal(err)
	}
	saved, err := r.SuspendMachine(t.Context(), machine.ID, strings.Repeat("9", 32), 123)
	if err != nil {
		t.Fatal(err)
	}
	host := &generationExportHost{diskHostDouble: disks}
	bundles := &exportStorageDouble{space: 2 << 40}
	r.diskHost, r.exportFiles = host, bundles
	client := registryTestClient(t, r)
	defer client.Close()
	if _, err := client.ExportDiskGeneration(t.Context(), saved.Generation.Disks.ID, strings.Repeat("e", 32)); err == nil {
		t.Fatal("RAM-owned disks were exported without their dirty guest pages")
	}
	var exports int
	if err := r.db.QueryRowContext(t.Context(), "SELECT count(*) FROM portable_exports").Scan(&exports); err != nil || exports != 0 || len(host.creates) != 0 || len(host.copies) != 0 || bundles.calls != 0 {
		t.Fatal("cold consistency refusal followed effects", exports, err)
	}
	current, err := client.Suspensions(t.Context())
	if err != nil || len(current) != 1 || !reflect.DeepEqual(current[0].Generation, saved.Generation) {
		t.Fatal("refused disk-only export changed paired recovery data", current, err)
	}
}

func TestCompleteExportRelationalBindingsRefuseRetainedMemberChanges(t *testing.T) {
	t.Parallel()
	r, machine, g, host, bundles, _ := generationExportFixture(t)
	defer func() { _ = r.Close() }()
	otherSpec := machine.Spec
	otherSpec.Name = "different-export-root"
	other, err := r.DefineMachine(t.Context(), DefineMachineRequest{RequestID: strings.Repeat("5", 32), Spec: otherSpec}, 123)
	if err != nil {
		t.Fatal(err)
	}
	root, err := r.PrepareRootDisk(t.Context(), other.Machine.ID, 123)
	if err != nil {
		t.Fatal(err)
	}
	p, err := r.reservePortableExport(t.Context(), PortableExport{Disks: &g}, strings.Repeat("e", 32), 123)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.db.ExecContext(t.Context(), "UPDATE portable_exports SET root_id=? WHERE id=?", root.ID, p.ID); err == nil {
		t.Fatal("existing complete export changed its frozen root selection")
	}
	original := p.VolumeCopies[1].ReaderID
	if _, err := r.db.ExecContext(t.Context(), "UPDATE portable_export_volumes SET reader_id=? WHERE export_id=? AND position=1", strings.Repeat("f", 32), p.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := r.PortableExports(t.Context()); !errors.Is(err, ErrPortableExport) {
		t.Fatal("retained complete export ignored a changed member identity", err)
	}
	if _, err := r.ExportDiskGeneration(t.Context(), g.ID, p.RequestID, 123); !errors.Is(err, ErrPortableExport) || len(host.creates) != 0 || bundles.calls != 0 {
		t.Fatal("changed member reached native or file effects", err)
	}
	if _, err := r.db.ExecContext(t.Context(), "UPDATE portable_export_volumes SET reader_id=? WHERE export_id=? AND position=1", original, p.ID); err != nil {
		t.Fatal(err)
	}
	items, err := r.PortableExports(t.Context())
	if err != nil || len(items) != 1 || !reflect.DeepEqual(items[0], p) {
		t.Fatal("refused member change rewrote its original receipt", items, err)
	}
}

func TestCompleteExportRetainedProgressMustMatchEveryRelationalBinding(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"reader-guid", "copy-hash", "cleanup", "missing-member", "unknown-state"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			r, _, g, host, bundles, _ := generationExportFixture(t)
			defer func() { _ = r.Close() }()
			p, err := r.reservePortableExport(t.Context(), PortableExport{Disks: &g}, strings.Repeat("e", 32), 123)
			if err != nil {
				t.Fatal(err)
			}
			statement := ""
			switch kind {
			case "reader-guid":
				statement = "UPDATE portable_export_volumes SET reader_guid='99999' WHERE export_id=? AND position=1"
			case "copy-hash":
				statement = "UPDATE portable_export_volumes SET copy_sha256='" + strings.Repeat("f", 64) + "' WHERE export_id=? AND position=1"
			case "cleanup":
				statement = "UPDATE portable_export_volumes SET cleaned=1 WHERE export_id=? AND position=1"
			case "missing-member":
				statement = "DELETE FROM portable_export_volumes WHERE export_id=? AND position=1"
			case "unknown-state":
				statement = "UPDATE portable_exports SET record=json_set(record,'$.volume_copies[1].unexpected',1) WHERE id=?"
			}
			if _, err := r.db.ExecContext(t.Context(), statement, p.ID); err != nil {
				t.Fatal(err)
			}
			if _, err := r.PortableExports(t.Context()); !errors.Is(err, ErrPortableExport) {
				t.Fatal("retained complete export ignored progress outside its payload", kind, err)
			}
			if _, err := r.ExportDiskGeneration(t.Context(), g.ID, p.RequestID, 123); !errors.Is(err, ErrPortableExport) || len(host.creates) != 0 || len(host.copies) != 0 || bundles.calls != 0 {
				t.Fatal("inconsistent retained progress reached physical effects", kind, err)
			}
		})
	}
}
