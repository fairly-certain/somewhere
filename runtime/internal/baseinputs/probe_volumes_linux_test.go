package baseinputs

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/runtime/internal/baseverify"
	"golang.org/x/sys/unix"
)

func TestVolumeSetRequiresActualWritesOnEveryIndependentFilesystem(t *testing.T) {
	t.Parallel()
	plan := strings.Repeat("3", 32)
	var first, peer []volumeProbeTarget
	var paths []string
	for i, role := range []string{"root", "database", "containers"} {
		path := t.TempDir()
		root, err := os.OpenRoot(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = root.Close() })
		payload := []byte(fmt.Sprintf(`{"machine_id":"first","role":%q,"nonce":"retained"}`, role))
		first = append(first, volumeProbeTarget{Root: root, Marker: baseverify.VolumeMarker{Payload: payload, Proof: baseverify.VolumeProof{VolumeID: fmt.Sprintf("first-%d", i), Key: role}}})
		paths = append(paths, path)
		other, err := os.OpenRoot(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		closeOther := other
		t.Cleanup(func() { _ = closeOther.Close() })
		if role == "containers" {
			// Only the data filesystem is shared; independent root identity cannot
			// hide the broken container volume mapping from this write owner.
			other = root
		}
		peer = append(peer, volumeProbeTarget{Root: other, Marker: baseverify.VolumeMarker{Payload: []byte(fmt.Sprintf(`{"machine_id":"peer","role":%q,"nonce":"different"}`, role)), Proof: baseverify.VolumeProof{VolumeID: fmt.Sprintf("peer-%d", i), Key: role}}})
	}
	proofs, err := probeVolumeSet(t.Context(), plan, first, true)
	if err != nil || len(proofs) != 3 {
		t.Fatal("whole-layout write did not acknowledge every volume", len(proofs), err)
	}
	for i, path := range paths {
		raw, err := os.ReadFile(filepath.Join(path, ".forge-base-verification-"+plan, "marker.json"))
		if err != nil || !bytes.Equal(raw, first[i].Marker.Payload) {
			t.Fatal("volume receipt preceded its actual durable marker", i, err)
		}
	}
	if proofs, err := probeVolumeSet(t.Context(), plan, peer, true); err == nil || len(proofs) != 0 {
		t.Fatal("aliased container volume returned a complete peer receipt", err)
	}
	if _, err := probeVolumeSet(t.Context(), plan, first, false); err != nil {
		t.Fatal("peer alias failure altered the first clone's persisted markers", err)
	}
}

// These tests execute the production filesystem owner against actual private
// directories. They prove file ownership/reopen behavior, not KVM disk isolation.
func TestVolumeMarkerIndependentAndAliasedFilesystems(t *testing.T) {
	t.Parallel()
	plan := strings.Repeat("1", 32)
	a, b := t.TempDir(), t.TempDir()
	first, err := os.OpenRoot(a)
	if err != nil {
		t.Fatal(err)
	}
	second, err := os.OpenRoot(b)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = second.Close() }()
	payloadA := []byte(`{"machine_id":"clone-a","volume_id":"container-a","nonce":"first"}`)
	payloadB := []byte(`{"machine_id":"clone-b","volume_id":"container-b","nonce":"second"}`)
	if err := probeVolumeMarker(first, plan, payloadA, true); err != nil {
		t.Fatal(err)
	}
	if err := probeVolumeMarker(second, plan, payloadB, true); err != nil {
		t.Fatal(err)
	}
	if err := probeVolumeMarker(first, plan, payloadB, true); err == nil {
		t.Fatal("aliased filesystem accepted the peer's volume marker")
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	first, err = os.OpenRoot(a)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = first.Close() }()
	if err := probeVolumeMarker(first, plan, payloadA, false); err != nil {
		t.Fatal("first marker did not persist across descriptor reopen", err)
	}
	if err := probeVolumeMarker(second, plan, payloadB, false); err != nil {
		t.Fatal("second marker was altered by the first clone", err)
	}
	name := filepath.Join(a, ".forge-base-verification-"+plan, "marker.json")
	actual, err := os.ReadFile(name)
	if err != nil || !bytes.Equal(actual, payloadA) {
		t.Fatal("refused peer write altered existing data", err)
	}
}

func TestVolumeMarkerRecoveryRetainsForeignAndPartialFiles(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"missing-directory", "missing-marker", "partial", "foreign", "complete-pending", "linked-pending", "foreign-link", "symlink-directory", "symlink-marker", "hardlink-marker", "fifo", "extra-entry", "writable-directory", "wrong-owner"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			if mode == "wrong-owner" && os.Geteuid() != 0 {
				t.Skip("requires root for the private wrong-UID fixture")
			}
			base := t.TempDir()
			root, err := os.OpenRoot(base)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = root.Close() }()
			plan := strings.Repeat("2", 32)
			name := filepath.Join(base, ".forge-base-verification-"+plan)
			marker, pending := filepath.Join(name, "marker.json"), filepath.Join(name, "marker.json.pending")
			expected := []byte(`{"machine_id":"clone-a","volume_id":"database-a","nonce":"unique"}`)
			if mode == "missing-directory" {
				if err := probeVolumeMarker(root, plan, expected, false); err == nil {
					t.Fatal("read-only probe created a missing directory")
				}
				if _, err := os.Stat(name); !os.IsNotExist(err) {
					t.Fatal("read-only refusal retained created storage", err)
				}
				return
			}
			if err := os.Mkdir(name, 0o700); err != nil {
				t.Fatal(err)
			}
			write := func(path string, data []byte) {
				t.Helper()
				if err := os.WriteFile(path, data, 0o400); err != nil {
					t.Fatal(err)
				}
			}
			write(marker, expected)
			var retained []byte
			switch mode {
			case "missing-marker", "partial", "foreign", "complete-pending", "fifo", "symlink-marker":
				if err := os.Remove(marker); err != nil {
					t.Fatal(err)
				}
			}
			switch mode {
			case "partial":
				retained = expected[:len(expected)/2]
				write(pending, retained)
			case "foreign":
				retained = []byte(`{"machine_id":"peer","volume_id":"peer"}`)
				write(marker, retained)
			case "complete-pending":
				write(pending, expected)
			case "linked-pending":
				if err := os.Link(marker, pending); err != nil {
					t.Fatal(err)
				}
			case "foreign-link":
				write(pending, expected)
				if err := os.Link(pending, filepath.Join(base, "outside-link")); err != nil {
					t.Fatal(err)
				}
			case "symlink-directory":
				if err := os.Rename(name, name+"-outside"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(filepath.Base(name)+"-outside", name); err != nil {
					t.Fatal(err)
				}
			case "symlink-marker":
				write(filepath.Join(base, "outside-file"), expected)
				if err := os.Symlink("../outside-file", marker); err != nil {
					t.Fatal(err)
				}
			case "hardlink-marker":
				if err := os.Link(marker, filepath.Join(base, "outside-file")); err != nil {
					t.Fatal(err)
				}
			case "fifo":
				if err := unix.Mkfifo(marker, 0o400); err != nil {
					t.Fatal(err)
				}
			case "extra-entry":
				write(filepath.Join(name, "foreign-data"), []byte("retain"))
			case "writable-directory":
				if err := os.Chmod(name, 0o777); err != nil {
					t.Fatal(err)
				}
			case "wrong-owner":
				if err := os.Chown(marker, 1000, 1000); err != nil {
					t.Fatal(err)
				}
			}
			if err := probeVolumeMarker(root, plan, expected, false); err == nil {
				t.Fatal("unsafe or incomplete read-only marker was accepted", mode)
			}
			if mode == "missing-marker" {
				if _, err := os.Stat(marker); !os.IsNotExist(err) {
					t.Fatal("read-only check repaired the missing marker", err)
				}
				return
			}
			err = probeVolumeMarker(root, plan, expected, true)
			if mode == "complete-pending" || mode == "linked-pending" {
				if err != nil {
					t.Fatal("positively owned publication could not recover", err)
				}
				if err := probeVolumeMarker(root, plan, expected, false); err != nil {
					t.Fatal(err)
				}
			} else if err == nil {
				t.Fatal("ambiguous marker was overwritten or claimed", mode)
			}
			if retained != nil {
				path := marker
				if mode == "partial" {
					path = pending
				}
				actual, err := os.ReadFile(path)
				if err != nil || !bytes.Equal(actual, retained) {
					t.Fatal("refused marker lost recovery bytes", err)
				}
			}
		})
	}
}
