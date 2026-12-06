package machined

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/guestcontrol"
)

type completeRestoreLaunch struct{ *launchHostDouble }

func (h completeRestoreLaunch) Start(ctx context.Context, a LaunchAttempt) error {
	if err := h.launchHostDouble.Start(ctx, a); err != nil {
		return err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	p := h.processes[a.ID]
	p.GuestBootID = fmt.Sprintf("%08x-bbbb-cccc-dddd-eeeeeeeeeeee", h.activations)
	h.processes[a.ID] = p
	return nil
}

func completeRestoreGuestHost(t *testing.T, physical launchHost, directory string, failedMount *bool, contacts *int) launchHost {
	t.Helper()
	return copiedIdentityGuestHost(t, physical, directory, failedMount, contacts, 3)
}

func copiedIdentityGuestHost(t *testing.T, physical launchHost, directory string, failedMount *bool, contacts *int, volumes int) launchHost {
	t.Helper()
	host := &identityGuestHost{launchHost: physical}
	host.open = func(_ context.Context, attempt LaunchAttempt) (net.Conn, error) {
		(*contacts)++
		if attempt.Plan.StorageLayout == nil || len(attempt.Plan.StorageLayout.Storage.Volumes) != volumes || attempt.Mode == portableRestoreMode && attempt.Plan.Network != nil {
			t.Error("identity boot omitted disks or acquired a network")
		}
		if err := (nativeLauncher{directory: directory}).validate(attempt); err != nil {
			t.Error("complete isolated boot violates the native mapping contract", err)
		}
		connection, agent := net.Pipe()
		go func() {
			defer func() { _ = agent.Close() }()
			_ = agent.SetDeadline(time.Now().Add(10 * time.Second))
			kind, data, err := readStreamFrame(agent)
			var request guestcontrol.Request
			if err != nil || kind != 1 || json.Unmarshal(data, &request) != nil || len(request.Argv) < 5 {
				t.Error("bad restore guest request", err)
				return
			}
			ready, _ := json.Marshal(guestcontrol.Ready{Protocol: 1, Version: "restore-fixture", BootID: attempt.Process.GuestBootID})
			if writeStreamFrame(agent, 7, ready) != nil {
				return
			}
			go func() { _, _ = io.Copy(io.Discard, agent) }()
			var output any
			switch request.Argv[3] {
			case builderStorageProgram:
				var p BuilderStorageReceipt
				if len(request.Argv) != 6 || request.Argv[5] != builderStorageProfileJSON || request.User != "root" || request.Directory != "/" || json.Unmarshal([]byte(request.Argv[4]), &p) != nil {
					t.Error("bad fixed builder storage request")
					return
				}
				if p.Action == "verify" && *failedMount {
					*failedMount = false
					_ = writeStreamFrame(agent, 6, []byte("1"))
					return
				}
				output = p
			case portableIdentityProgram:
				var p PortableIdentityPreparation
				if json.Unmarshal([]byte(request.Argv[4]), &p) != nil {
					t.Error("bad identity preparation")
					return
				}
				p.OldMachineID = strings.Repeat("6", 32)
				output = p
			case guestIdentityProgram:
				var b GuestActivationBinding
				if json.Unmarshal([]byte(request.Argv[4]), &b) != nil {
					t.Error("bad identity activation")
					return
				}
				output = GuestActivationReceipt{Binding: b, Identity: GuestInstanceIdentity{Binding: b.GuestInstanceBinding, GuestMachineID: b.MachineID, PublicKeys: map[string]string{"rsa": digest([]byte("rsa:" + b.MachineID)), "ecdsa": digest([]byte("ecdsa:" + b.MachineID)), "ed25519": digest([]byte("ed25519:" + b.MachineID))}}}
			case portableStorageCheckProgram:
				if *failedMount {
					*failedMount = false
					_ = writeStreamFrame(agent, 6, []byte("1"))
					return
				}
				var c PortableStorageCheck
				if json.Unmarshal([]byte(request.Argv[4]), &c) != nil {
					t.Error("bad storage check")
					return
				}
				c.Mounts = []string{"/", "/var/lib/postgresql"}
				output = c
			default:
				t.Error("caller controlled restore recipe")
				return
			}
			data, err = json.Marshal(output)
			if err == nil && writeStreamFrame(agent, 4, data) == nil {
				_ = writeStreamFrame(agent, 6, []byte("0"))
			}
		}()
		return connection, nil
	}
	return host
}
