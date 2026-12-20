//go:build linux

package machined

import (
	"bufio"
	"encoding/hex"
	"io"
	"maps"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
)

type fakeSystemdProps struct {
	mu      sync.RWMutex
	unit    map[string]dbus.Variant
	service map[string]dbus.Variant
	err     *dbus.Error
}

func (p *fakeSystemdProps) GetAll(iface string) (map[string]dbus.Variant, *dbus.Error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.err != nil {
		return nil, p.err
	}
	switch iface {
	case systemdUnitIface:
		return maps.Clone(p.unit), nil
	case systemdService:
		return maps.Clone(p.service), nil
	default:
		return nil, dbus.NewError("org.freedesktop.DBus.Error.UnknownInterface", nil)
	}
}

func (p *fakeSystemdProps) set(unit, service map[string]dbus.Variant) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if unit != nil {
		p.unit = maps.Clone(unit)
	}
	if service != nil {
		p.service = maps.Clone(service)
	}
}

func (p *fakeSystemdProps) setUnitProp(key string, val dbus.Variant) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.unit[key] = val
}

func (p *fakeSystemdProps) setServiceProp(key string, val dbus.Variant) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.service[key] = val
}

type fakeSystemdManager struct {
	mu       sync.RWMutex
	unitPath dbus.ObjectPath
	getErr   *dbus.Error
}

func (m *fakeSystemdManager) GetUnit(_ string) (dbus.ObjectPath, *dbus.Error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.getErr != nil {
		return "", m.getErr
	}
	return m.unitPath, nil
}

func (m *fakeSystemdManager) setErr(err *dbus.Error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.getErr = err
}

func TestSystemdDBusObserveUnitPreservesLifecycleChecks(t *testing.T) {
	t.Parallel()
	binary, err := exec.LookPath("dbus-daemon")
	if err != nil {
		t.Skip("private D-Bus wire tests require dbus-daemon")
	}
	dir := artifactRuntimeDirectory(t)
	socket := filepath.Join(dir, "bus")
	address := "unix:path=" + socket
	daemon := exec.CommandContext(t.Context(), binary, "--session", "--nofork", "--print-address=1", "--address="+address)
	daemon.Stderr = io.Discard
	stdout, err := daemon.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := daemon.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = daemon.Process.Kill()
		_ = daemon.Wait()
	})
	received := make(chan error, 1)
	go func() { _, err := bufio.NewReader(stdout).ReadString('\n'); received <- err }()
	select {
	case err := <-received:
		if err != nil {
			t.Fatal("private bus startup failed", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("private bus startup timed out")
	}
	server, err := dbus.Connect(address, dbus.WithContext(t.Context()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	client, err := dbus.Connect(address, dbus.WithContext(t.Context()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	reply, err := server.RequestName(systemdName, dbus.NameFlagDoNotQueue)
	if err != nil || reply != dbus.RequestNameReplyPrimaryOwner {
		t.Fatalf("failed to claim %s: reply=%v err=%v", systemdName, reply, err)
	}

	unitName := "forge-vm-test-1234.service"
	unitPath := dbus.ObjectPath("/org/freedesktop/systemd1/unit/forge_2dvm_2dtest_2d1234_2eservice")
	manager := &fakeSystemdManager{unitPath: unitPath}
	props := &fakeSystemdProps{}
	if err := server.Export(manager, systemdPath, systemdManager); err != nil {
		t.Fatal(err)
	}
	if err := server.Export(props, unitPath, "org.freedesktop.DBus.Properties"); err != nil {
		t.Fatal(err)
	}
	var owner string
	if err := client.BusObject().CallWithContext(t.Context(), "org.freedesktop.DBus.GetNameOwner", 0, systemdName).Store(&owner); err != nil {
		t.Fatal(err)
	}
	session := &systemdSession{conn: client, owner: owner}

	invHex := strings.Repeat("ab", 16)
	invBytes, err := hex.DecodeString(invHex)
	if err != nil {
		t.Fatal(err)
	}
	attempt := LaunchAttempt{
		Stage: "running",
		Plan:  LaunchReview{UnitName: unitName},
		Process: LaunchObservation{
			PID:          uint32(os.Getpid()),
			InvocationID: invHex,
		},
	}

	// Active unit with matching InvocationID and measured memory.
	props.set(
		map[string]dbus.Variant{
			"LoadState":    dbus.MakeVariant("loaded"),
			"ActiveState":  dbus.MakeVariant("active"),
			"SubState":     dbus.MakeVariant("running"),
			"InvocationID": dbus.MakeVariant(invBytes),
			"Job":          dbus.MakeVariant(systemdJob{ID: 0, Path: "/"}),
		},
		map[string]dbus.Variant{
			"MainPID":       dbus.MakeVariant(attempt.Process.PID),
			"ControlGroup":  dbus.MakeVariant("/system.slice/" + unitName),
			"MemoryCurrent": dbus.MakeVariant(uint64(123456)),
		},
	)
	obs, err := session.observeUnit(t.Context(), attempt)
	if err != nil || !obs.active || obs.pending || !obs.memoryKnown || obs.memory != 123456 || obs.invocation != invHex {
		t.Fatalf("active unit observation failed: obs=%+v err=%v", obs, err)
	}

	// MemoryCurrent == math.MaxUint64 maps to unknown memory (not measured 0).
	props.setServiceProp("MemoryCurrent", dbus.MakeVariant(uint64(math.MaxUint64)))
	obs, err = session.observeUnit(t.Context(), attempt)
	if err != nil || obs.memoryKnown {
		t.Fatalf("expected unset MemoryCurrent to be unknown: obs=%+v err=%v", obs, err)
	}

	// Queued stop job marks the unit pending (never accepted as active ready).
	props.setUnitProp("Job", dbus.MakeVariant(systemdJob{ID: 42, Path: "/org/freedesktop/systemd1/job/42"}))
	obs, err = session.observeUnit(t.Context(), attempt)
	if err != nil || !obs.pending {
		t.Fatalf("expected queued job to mark unit pending: obs=%+v err=%v", obs, err)
	}
	props.setUnitProp("Job", dbus.MakeVariant(systemdJob{ID: 0, Path: "/"}))

	// Deactivating unit marks the unit pending (never accepted as active ready).
	props.setUnitProp("ActiveState", dbus.MakeVariant("deactivating"))
	props.setUnitProp("SubState", dbus.MakeVariant("stop-sigterm"))
	obs, err = session.observeUnit(t.Context(), attempt)
	if err != nil || !obs.pending {
		t.Fatalf("expected deactivating unit to be pending: obs=%+v err=%v", obs, err)
	}
	props.setUnitProp("ActiveState", dbus.MakeVariant("active"))
	props.setUnitProp("SubState", dbus.MakeVariant("running"))

	// Stale InvocationID is rejected.
	otherInv, _ := hex.DecodeString(strings.Repeat("cd", 16))
	props.setUnitProp("InvocationID", dbus.MakeVariant(otherInv))
	if _, err := session.observeUnit(t.Context(), attempt); err == nil {
		t.Fatal("expected stale InvocationID to be rejected")
	}

	// NoSuchUnit on a running attempt is rejected as not loaded (not silently inactive).
	manager.setErr(dbus.NewError("org.freedesktop.systemd1.NoSuchUnit", nil))
	if _, err := session.observeUnit(t.Context(), attempt); err == nil {
		t.Fatal("expected NoSuchUnit on running attempt to be rejected")
	}
}

func TestSystemdDBusPropertiesConversion(t *testing.T) {
	t.Parallel()
	invHex := strings.Repeat("12", 16)
	invBytes, err := hex.DecodeString(invHex)
	if err != nil {
		t.Fatal(err)
	}
	unitProps := map[string]dbus.Variant{
		"LoadState":    dbus.MakeVariant("loaded"),
		"ActiveState":  dbus.MakeVariant("deactivating"),
		"SubState":     dbus.MakeVariant("stop-sigterm"),
		"InvocationID": dbus.MakeVariant(invBytes),
		"Job":          dbus.MakeVariant([]any{uint32(99), dbus.ObjectPath("/org/freedesktop/systemd1/job/99")}),
	}
	serviceProps := map[string]dbus.Variant{
		"MainPID":       dbus.MakeVariant(uint32(4321)),
		"ControlGroup":  dbus.MakeVariant("/system.slice/forge-vm-a.service"),
		"MemoryCurrent": dbus.MakeVariant(uint64(math.MaxUint64)),
	}
	props, err := systemdDBusProperties(unitProps, serviceProps)
	if err != nil {
		t.Fatal(err)
	}
	if props["LoadState"] != "loaded" || props["ActiveState"] != "deactivating" || props["Job"] != "99" || props["InvocationID"] != invHex || props["MemoryCurrent"] != "[not set]" || props["MainPID"] != "4321" {
		t.Fatalf("unexpected converted properties: %+v", props)
	}
	attempt := LaunchAttempt{Stage: "running", Plan: LaunchReview{UnitName: "forge-vm-a.service"}, Process: LaunchObservation{PID: 4321, InvocationID: invHex}}
	obs, err := parseSystemdProperties(props, nil, attempt)
	if err != nil || !obs.pending || obs.memoryKnown {
		t.Fatalf("unexpected observation from deactivating+job properties: obs=%+v err=%v", obs, err)
	}
}
