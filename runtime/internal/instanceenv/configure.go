// Package instanceenv installs public per-instance settings after clone identity activation.
package instanceenv

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/guestcontrol"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
)

//go:embed configure.py
var program string

var label = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,252}$`)

// Binding selects one verified running clone, never a caller-selected path or command.
type Binding struct {
	MachineID   string `json:"machine_id" yaml:"machine_id"`
	RootID      string `json:"root_id" yaml:"root_id"`
	RootGUID    string `json:"root_guid" yaml:"root_guid"`
	GuestBootID string `json:"guest_boot_id" yaml:"guest_boot_id"`
	Name        string `json:"name" yaml:"name"`
	User        string `json:"user" yaml:"user"`
	// URLHost is the browser links' host, <name>.sw.localhost, which forged's web
	// proxy serves on this host; SSHHost is the name in the Forge DNS zone that
	// SSH and the guest's own lookups use. Provisioning records the same two.
	URLHost   string `json:"url_host" yaml:"url_host"`
	SSHHost   string `json:"ssh_host" yaml:"ssh_host"`
	HostAlias string `json:"host_alias" yaml:"host_alias"`
}

type request struct {
	Binding  Binding `json:"binding" yaml:"binding"`
	Contents string  `json:"contents" yaml:"contents"`
}

// Receipt acknowledges the current public settings, not running application readiness.
type Receipt struct {
	Binding    Binding `json:"binding" yaml:"binding"`
	CoreSHA256 string  `json:"core_sha256" yaml:"core_sha256"`
	FileSHA256 string  `json:"file_sha256" yaml:"file_sha256"`
	Created    bool    `json:"created" yaml:"created"`
}

func contents(b Binding) string {
	var out bytes.Buffer
	for _, field := range []struct{ key, value string }{
		{"SOMEWHERE_BACKEND", "firecracker"}, {"SOMEWHERE_MACHINE", b.Name}, {"SOMEWHERE_URL_HOST", b.URLHost}, {"SOMEWHERE_SSH_HOST", b.SSHHost},
		{"SOMEWHERE_HOST_ALIAS", b.HostAlias}, {"SOMEWHERE_HOST_HOME", ""}, {"SOMEWHERE_GUEST_USER", b.User},
	} {
		fmt.Fprintf(&out, "%s=%s\n", field.key, strconv.Quote(field.value))
	}
	return out.String()
}

func target(ctx context.Context, client *machined.Client, id string) (Binding, error) {
	items, err := client.ObserveMachines(ctx)
	if err != nil {
		return Binding{}, err
	}
	var selected *machined.MachineObservation
	for _, item := range items.Machines {
		if item.Machine.ID == id {
			selected = &item
			break
		}
	}
	if selected == nil || selected.State != "running" || !selected.ControlReady || selected.RootDisk == nil || selected.RootDisk.Stage != "ready" || selected.Machine.Spec.GuestIdentity != 1 || selected.Machine.Spec.Purpose == machined.BaseBuilderPurpose {
		return Binding{}, errors.New("instance configuration requires a verified running clone; builders remain protected")
	}
	network, err := client.NetworkInventory(ctx)
	if err != nil {
		return Binding{}, err
	}
	if network.Topology == nil || network.Topology.Stage != "topology-ready" || network.Resolver == nil || network.Resolver.Stage != "ready" || !label.MatchString(network.Resolver.Plan.Domain) {
		return Binding{}, errors.New("instance configuration requires the ready Forge network and DNS domain")
	}
	launches, err := client.Launches(ctx)
	if err != nil {
		return Binding{}, err
	}
	for _, attempt := range launches {
		if attempt.ID == selected.AttemptID && attempt.MachineID == id && attempt.Stage == "running" && attempt.Process.GuestBootID != "" && attempt.Plan.Root.ID == selected.RootDisk.ID && attempt.Plan.Root.GUID == selected.RootDisk.GUID && attempt.Plan.Spec == selected.Machine.Spec {
			return Binding{MachineID: id, RootID: selected.RootDisk.ID, RootGUID: selected.RootDisk.GUID, GuestBootID: attempt.Process.GuestBootID, Name: selected.Machine.Spec.Name, User: selected.Machine.GuestUser, URLHost: selected.Machine.Spec.Name + ".sw.localhost", SSHHost: selected.Machine.Spec.Name + "." + network.Resolver.Plan.Domain, HostAlias: network.Topology.Gateway}, nil
		}
	}
	return Binding{}, errors.New("instance configuration could not bind the selected live boot")
}

// Configure creates missing public settings or validates matching settings while
// preserving additional provisioning fields. Conflicting files remain untouched.
func Configure(ctx context.Context, client *machined.Client, id string) (Receipt, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	binding, err := target(ctx, client, id)
	if err != nil {
		return Receipt{}, err
	}
	selected := request{Binding: binding, Contents: contents(binding)}
	data, err := json.Marshal(selected)
	if err != nil {
		return Receipt{}, err
	}
	connection, err := client.OpenGuestControl(ctx, id)
	if err != nil {
		return Receipt{}, err
	}
	var output limitedOutput
	result, err := guestcontrol.Execute(ctx, connection, guestcontrol.Request{Method: "exec", User: binding.User, ExpectedBootID: binding.GuestBootID, Argv: []string{"/usr/bin/python3", "-I", "-c", program, string(data)}}, guestcontrol.Streams{Output: &output, Error: io.Discard})
	if err != nil {
		return Receipt{}, err
	}
	if result.ExitCode != 0 {
		return Receipt{}, errors.New("instance configuration refused; retain conflicting settings and inspect the selected guest")
	}
	var receipt Receipt
	decoder := json.NewDecoder(bytes.NewReader(output.data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&receipt) != nil || decoder.Decode(new(any)) != io.EOF {
		return Receipt{}, errors.New("invalid instance configuration acknowledgement")
	}
	sum := sha256.Sum256([]byte(selected.Contents))
	digest, decodeErr := hex.DecodeString(receipt.FileSHA256)
	if receipt.Binding != binding || receipt.CoreSHA256 != hex.EncodeToString(sum[:]) || decodeErr != nil || len(digest) != sha256.Size {
		return Receipt{}, errors.New("instance configuration acknowledgement belongs to another instance or settings")
	}
	return receipt, nil
}

type limitedOutput struct{ data []byte }

func (w *limitedOutput) Write(p []byte) (int, error) {
	if len(w.data)+len(p) > 4096 {
		return 0, errors.New("instance acknowledgement exceeds limit")
	}
	w.data = append(w.data, p...)
	return len(p), nil
}
