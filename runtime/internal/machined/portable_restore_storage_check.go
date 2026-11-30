package machined

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"github.com/fairly-certain/somewhere/runtime/internal/guestcontrol"
)

//go:embed portable_storage_check.py
var portableStorageCheckProgram string

const storageDeviceIdentityCapability = "guest-storage-device-identities"

var storageSerialPattern = regexp.MustCompile(`^[0-9]{1,20}$`)

type PortableStorageDevice struct {
	Path   string `json:"path" yaml:"path"`
	Bytes  int64  `json:"bytes" yaml:"bytes"`
	Serial string `json:"serial,omitempty" yaml:"serial,omitempty"`
}
type PortableStorageCheck struct {
	Schema        int                     `json:"schema,omitempty" yaml:"schema,omitempty"`
	Binding       GuestActivationBinding  `json:"binding" yaml:"binding"`
	StorageSHA256 string                  `json:"storage_sha256" yaml:"storage_sha256"`
	Devices       []PortableStorageDevice `json:"devices" yaml:"devices"`
	Mounts        []string                `json:"mounts" yaml:"mounts"`
}

func copiedStorageCheckInput(layout *StorageLayout, attempt LaunchAttempt) PortableStorageCheck {
	sum := sha256.Sum256([]byte(portableStorageCheckProgram))
	input := PortableStorageCheck{Binding: identityBinding(attempt), StorageSHA256: layoutDigest(layout)}
	input.Binding.RecipeSHA256 = hex.EncodeToString(sum[:])
	input.Devices = storageDevices(layout)
	return input
}

func validatePortableStorageCheck(p PortableRestore) error {
	if p.Archive.Manifest.Schema == 1 {
		if p.StorageCheck != nil {
			return ErrPortableRestore
		}
		return nil
	}
	if p.StorageCheck == nil {
		if p.Stage == "stopping" || p.Stage == "ready" {
			return ErrPortableRestore
		}
		return nil
	}
	if p.Layout == nil || p.Identity == nil || p.SecondAttemptID == "" {
		return ErrPortableRestore
	}
	return validateCopiedStorageCheck(p.Layout, *p.Identity, p.SecondAttemptID, *p.StorageCheck)
}
func validateCopiedStorageCheck(layout *StorageLayout, identity GuestInstanceIdentity, attemptID string, receipt PortableStorageCheck) error {
	c := &receipt
	b := c.Binding
	if b.GuestInstanceBinding != identity.Binding || b.AttemptID != attemptID || !bootIDPattern.MatchString(b.GuestBootID) || !bootIDPattern.MatchString(b.HostBootID) || !importIDPattern.MatchString(b.InvocationID) || !artifactDigestPattern.MatchString(b.RecipeSHA256) || c.StorageSHA256 != layoutDigest(layout) || len(c.Devices) != len(layout.Storage.Volumes) || len(c.Mounts) == 0 || !slices.IsSorted(c.Mounts) || !slices.Contains(c.Mounts, "/") {
		return ErrPortableRestore
	}
	if err := validateStorageDevices(layout, c.Devices, c.Schema); err != nil {
		return ErrPortableRestore
	}
	for i, target := range c.Mounts {
		if !strings.HasPrefix(target, "/") || i > 0 && target == c.Mounts[i-1] {
			return ErrPortableRestore
		}
	}
	return nil
}

func (r *Registry) checkPortableGuestStorage(ctx context.Context, p PortableRestore, attempt LaunchAttempt) (PortableStorageCheck, error) {
	return r.checkCopiedGuestStorage(ctx, p.Layout, *p.Identity, attempt)
}
func (r *Registry) checkCopiedGuestStorage(ctx context.Context, layout *StorageLayout, identity GuestInstanceIdentity, attempt LaunchAttempt) (PortableStorageCheck, error) {
	input := copiedStorageCheckInput(layout, attempt)
	input.Schema = 2
	devices, err := r.checkedGuestStorageDevices(ctx, layout, attempt)
	if err != nil {
		return input, portableRestoreError(err)
	}
	input.Devices = devices
	raw, err := json.Marshal(input)
	if err != nil {
		return input, err
	}
	connection, err := r.launcher.OpenControl(ctx, attempt)
	if err != nil {
		return input, err
	}
	var output, diagnostic preparationOutput
	result, err := guestcontrol.Execute(ctx, connection, guestcontrol.Request{Method: "exec", ExpectedBootID: input.Binding.GuestBootID, User: "root", Directory: "/", Argv: []string{"/usr/bin/python3", "-I", "-c", portableStorageCheckProgram, string(raw)}, Environment: map[string]string{"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}}, guestcontrol.Streams{Output: &output, Error: &diagnostic})
	if err != nil || result.ExitCode != 0 || result.Ready.BootID != input.Binding.GuestBootID {
		return input, portableRestoreError(err)
	}
	var receipt PortableStorageCheck
	decoder := json.NewDecoder(bytes.NewReader(output.Bytes()))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&receipt) != nil || !errors.Is(decoder.Decode(new(any)), io.EOF) || receipt.Schema != input.Schema || receipt.Binding != input.Binding || receipt.StorageSHA256 != input.StorageSHA256 || !reflect.DeepEqual(receipt.Devices, input.Devices) {
		return receipt, ErrPortableRestore
	}
	if validateCopiedStorageCheck(layout, identity, attempt.ID, receipt) != nil {
		return receipt, ErrPortableRestore
	}
	after, err := r.checkedGuestStorageDevices(ctx, layout, attempt)
	if err != nil || !reflect.DeepEqual(after, devices) {
		return receipt, portableRestoreError(err)
	}
	r.launchMu.Lock()
	defer r.launchMu.Unlock()
	current, err := r.launchAttempt(ctx, attempt.ID)
	if err != nil || current.Desired != "running" || current.Process.GuestBootID != input.Binding.GuestBootID || current.Process.InvocationID != input.Binding.InvocationID || current.Plan.StorageLayout == nil || layoutDigest(current.Plan.StorageLayout) != input.StorageSHA256 {
		return receipt, portableRestoreError(err)
	}
	return receipt, nil
}
