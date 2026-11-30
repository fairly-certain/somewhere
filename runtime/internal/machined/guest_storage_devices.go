package machined

import (
	"context"
	"errors"
)

func storageDevices(layout *StorageLayout) []PortableStorageDevice {
	var devices []PortableStorageDevice
	for i, v := range layout.Storage.Volumes {
		devices = append(devices, PortableStorageDevice{Path: "/dev/vd" + string(rune('a'+i)), Bytes: v.Bytes})
	}
	return devices
}

func validateStorageDevices(layout *StorageLayout, devices []PortableStorageDevice, schema int) error {
	if layout == nil || schema != 0 && schema != 2 || len(devices) != len(layout.Storage.Volumes) {
		return ErrStorageLayout
	}
	seen := map[string]bool{}
	for i, expected := range storageDevices(layout) {
		d := devices[i]
		if d.Path != expected.Path || d.Bytes != expected.Bytes || schema == 0 && d.Serial != "" || schema == 2 && (!storageSerialPattern.MatchString(d.Serial) || seen[d.Serial]) {
			return ErrStorageLayout
		}
		seen[d.Serial] = true
	}
	return nil
}

// Both formatting and observational checks bind devices through this owner.
// Neither caller can supply serials or a guest device order independently.
func (r *Registry) checkedGuestStorageDevices(ctx context.Context, layout *StorageLayout, attempt LaunchAttempt) ([]PortableStorageDevice, error) {
	if layout == nil || layoutDigest(attempt.Plan.StorageLayout) != layoutDigest(layout) {
		return nil, ErrStorageLayout
	}
	devices := storageDevices(layout)
	serials, err := r.launcher.StorageSerials(ctx, attempt)
	if err != nil || len(serials) != len(devices) {
		return nil, errors.Join(ErrStorageLayout, err)
	}
	for i, serial := range serials {
		devices[i].Serial = serial
	}
	if err := validateStorageDevices(layout, devices, 2); err != nil {
		return nil, err
	}
	return devices, nil
}
