//go:build linux

package baseinputs

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"reflect"
	"strings"
	"syscall"

	"github.com/fairly-certain/somewhere/runtime/internal/baseverify"
	"github.com/fairly-certain/somewhere/runtime/internal/strictfile"
)

type volumeProbeIntent struct {
	Schema      int                      `json:"schema"`
	WriteStepID string                   `json:"write_step_id"`
	Volumes     []baseverify.VolumeProof `json:"volumes"`
}

func probeCloneVolumes(ctx context.Context, e baseverify.Envelope, spec baseverify.ProbeSpec, state *os.Root) ([]baseverify.VolumeProof, error) {
	markers, err := spec.VolumeMarkers(e)
	if err != nil || len(markers) == 0 {
		return nil, err
	}
	proofs := make([]baseverify.VolumeProof, len(markers))
	for i, m := range markers {
		proofs[i] = m.Proof
	}
	intent := volumeProbeIntent{1, spec.WriteStepID, proofs}
	if spec.Phase == "write" {
		if err := clearPending(state, "volume-intent.json"); err != nil {
			return nil, err
		}
	}

	if raw, err := readOwnedSealingFile(state, "volume-intent.json", 0o400, 0, 16384); err == nil {
		var stored volumeProbeIntent
		if decode(raw, &stored) != nil || !reflect.DeepEqual(stored, intent) {
			return nil, baseverify.ErrInspection
		}
		if err := syncCloneReceipt(state, "volume-intent.json"); err != nil {
			return nil, err
		}
	} else if errors.Is(err, os.ErrNotExist) && spec.Phase == "write" {
		if err := saveJSON(state, "volume-intent.json", intent); err != nil {
			return nil, err
		}
	} else {
		return nil, errors.Join(baseverify.ErrInspection, err)
	}
	var targets []volumeProbeTarget
	defer func() {
		for _, t := range targets {
			_ = t.Root.Close()
		}
	}()
	for i, marker := range markers {
		volume, err := os.OpenRoot(e.Binding.Storage.Volumes[i].Target)
		if err != nil {
			return nil, err
		}
		targets = append(targets, volumeProbeTarget{Root: volume, Marker: marker})
	}
	return probeVolumeSet(ctx, spec.Challenge.PlanID, targets, spec.Phase == "write")
}

type volumeProbeTarget struct {
	Root   *os.Root
	Marker baseverify.VolumeMarker
}

// No receipt is returned unless every scoped filesystem has acknowledged its
// own marker. Partial writes retain their independent ownership for retry.
func probeVolumeSet(ctx context.Context, plan string, targets []volumeProbeTarget, writing bool) ([]baseverify.VolumeProof, error) {
	var proofs []baseverify.VolumeProof
	for _, target := range targets {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := probeVolumeMarker(target.Root, plan, target.Marker.Payload, writing); err != nil {
			return nil, err
		}
		proofs = append(proofs, target.Marker.Proof)
	}
	return proofs, nil
}

// This filesystem owner is also used with private roots in source tests. The
// guest entry point separately requires root and a checked native mount binding.
func probeVolumeMarker(volume *os.Root, plan string, expected []byte, writing bool) error {
	if len(plan) != 32 || strings.Trim(plan, "0123456789abcdef") != "" || len(expected) == 0 || len(expected) > 16384 {
		return baseverify.ErrInspection
	}
	name := ".forge-base-verification-" + plan
	if writing {
		if err := volume.Mkdir(name, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
		if err := syncRoot(volume); err != nil {
			return err
		}
	}
	pinned, err := strictfile.Open(volume, name, os.O_RDONLY|syscall.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer func() { _ = pinned.Close() }()
	info, err := pinned.Stat()
	if err != nil {
		return err
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || info.Mode().Perm() != 0o700 || int64(owner.Uid) != int64(os.Geteuid()) {
		return baseverify.ErrInspection
	}
	parent, err := volume.Stat(".")
	if err != nil {
		return err
	}
	parentStat, ok := parent.Sys().(*syscall.Stat_t)
	if !ok || parentStat.Dev != owner.Dev {
		return baseverify.ErrInspection
	}
	directory, err := volume.OpenRoot(name)
	if err != nil {
		return err
	}
	defer func() { _ = directory.Close() }()
	current, err := directory.Stat(".")
	if err != nil || !os.SameFile(info, current) {
		return errors.Join(baseverify.ErrInspection, err)
	}
	listing, err := directory.Open(".")
	if err != nil {
		return err
	}
	entries, err := listing.ReadDir(-1)
	err = errors.Join(err, listing.Close())
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.Name() != "marker.json" && entry.Name() != "marker.json.pending" {
			return baseverify.ErrInspection
		}
	}
	// Inspect both names before any scratch recovery. A foreign or ambiguous
	// file is retained even if the other name contains our expected payload.
	for _, file := range []string{"marker.json", "marker.json.pending"} {
		raw, err := readVolumeMarker(directory, file)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || !bytes.Equal(raw, expected) {
			return errors.Join(baseverify.ErrInspection, err)
		}
		if file == "marker.json.pending" && !writing {
			return baseverify.ErrInspection
		}
	}
	if writing {
		if err := clearPending(directory, "marker.json"); err != nil {
			return err
		}
	}
	raw, err := readOwnedSealingFile(directory, "marker.json", 0o400, owner.Uid, 16384)
	if errors.Is(err, os.ErrNotExist) && writing {
		if err := publishFile(directory, "marker.json", bytes.NewReader(expected)); err != nil {
			return err
		}
		raw, err = readOwnedSealingFile(directory, "marker.json", 0o400, owner.Uid, 16384)
	}
	if err != nil || !bytes.Equal(raw, expected) {
		return errors.Join(baseverify.ErrInspection, err)
	}
	if err := syncCloneReceipt(directory, "marker.json"); err != nil {
		return err
	}
	after, err := volume.Lstat(name)
	if err != nil || !os.SameFile(after, info) {
		return errors.Join(baseverify.ErrInspection, err)
	}
	return syncRoot(volume)
}

func readVolumeMarker(root *os.Root, name string) ([]byte, error) {
	f, err := strictfile.Open(root, name, os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	s, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || int64(s.Uid) != int64(os.Geteuid()) || s.Nlink < 1 || s.Nlink > 2 || info.Size() < 1 || info.Size() > 16384 || info.Mode().Perm() != 0o400 && (name != "marker.json.pending" || info.Mode().Perm() != 0o600) {
		return nil, baseverify.ErrInspection
	}
	parent, err := root.Stat(".")
	if err != nil {
		return nil, err
	}
	parentStat, ok := parent.Sys().(*syscall.Stat_t)
	if !ok || parentStat.Dev != s.Dev {
		return nil, baseverify.ErrInspection
	}
	return io.ReadAll(io.LimitReader(f, 16385))
}
