package machined

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"golang.org/x/sys/unix"
)

type nativeSnapshots struct{ nativeLauncher }

func newSnapshotHost(directory string) snapshotHost {
	return nativeSnapshots{nativeLauncher: nativeLauncher{directory: directory, runner: runner.ExecRunner{}}}
}

type snapshotAPI struct {
	client    *http.Client
	transport *http.Transport
	pidfd     int
	unit      unitObservation
	source    LaunchAttempt
}

func (n nativeSnapshots) openAPI(ctx context.Context, source LaunchAttempt) (*snapshotAPI, error) {
	if source.Process.PID == 0 || !importIDPattern.MatchString(source.Process.InvocationID) {
		return nil, ErrSuspension
	}
	api, err := n.connectAPI(ctx, source)
	if err != nil {
		return nil, err
	}
	if _, err := api.state(ctx); err != nil {
		api.close()
		return nil, err
	}
	return api, nil
}

func (n nativeSnapshots) connectAPI(ctx context.Context, source LaunchAttempt) (*snapshotAPI, error) {
	boot, err := currentHostBootID()
	if err != nil || boot != source.HostBootID {
		return nil, errors.Join(ErrSuspension, err)
	}
	unit, err := n.unit(ctx, source)
	if err != nil || !unit.active || source.Process.PID != 0 && unit.pid != source.Process.PID || source.Process.InvocationID != "" && unit.invocation != source.Process.InvocationID {
		return nil, errors.Join(ErrSuspension, err)
	}
	fd, err := unix.PidfdOpen(int(unit.pid), 0)
	if err != nil {
		return nil, err
	}
	transport := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return dialSupervised(ctx, source.Plan.APISocket, source.Plan.Identity.UID, unit, fd)
	}}
	client := &http.Client{Transport: transport, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
	api := &snapshotAPI{client: client, transport: transport, pidfd: fd, unit: unit, source: source}
	if _, err := api.vmState(ctx); err != nil {
		api.close()
		return nil, err
	}
	return api, nil
}
func (a *snapshotAPI) close() { a.transport.CloseIdleConnections(); _ = unix.Close(a.pidfd) }
func (a *snapshotAPI) request(ctx context.Context, method, path string, payload any) ([]byte, error) {
	if err := liveProcess(a.pidfd); err != nil {
		return nil, err
	}
	var body []byte
	var err error
	if payload != nil {
		body, err = json.Marshal(payload)
		if err != nil {
			return nil, err
		}
	}
	request, err := http.NewRequestWithContext(ctx, method, "http://vmm"+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := a.client.Do(request)
	if err != nil {
		return nil, err
	}
	defer func() { _ = response.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(response.Body, 1<<20+1))
	if err != nil || len(data) > 1<<20 {
		return nil, ErrSuspension
	}
	expected := http.StatusNoContent
	if method == http.MethodGet {
		expected = http.StatusOK
	}
	if response.StatusCode != expected {
		return nil, errors.New("checked VMM snapshot API request failed; source and private files retained")
	}
	if err := liveProcess(a.pidfd); err != nil {
		return nil, err
	}
	return data, nil
}
func (a *snapshotAPI) state(ctx context.Context) (string, error) {
	state, err := a.vmState(ctx)
	if err != nil || state == "Not started" {
		return "", errors.Join(ErrSuspension, err)
	}
	return state, nil
}

func (a *snapshotAPI) vmState(ctx context.Context) (string, error) {
	data, err := a.request(ctx, http.MethodGet, "/", nil)
	if err != nil {
		return "", err
	}
	var info struct {
		App     string `json:"app_name"`
		ID      string `json:"id"`
		Version string `json:"vmm_version"`
		State   string `json:"state"`
	}
	if json.Unmarshal(data, &info) != nil || info.App != "Firecracker" || info.ID != a.source.ID || info.Version != a.source.Plan.VMM.RuntimeVersion || info.State != "Running" && info.State != "Paused" && info.State != "Not started" {
		return "", ErrSuspension
	}
	return info.State, nil
}
func expectedSnapshotConfig(source LaunchAttempt, data []byte) error {
	var actual map[string]any
	if json.Unmarshal(data, &actual) != nil {
		return ErrSuspension
	}
	for key, value := range actual {
		switch key {
		case "boot-source", "machine-config", "drives", "vsock", "entropy", "network-interfaces", "logger", "metrics":
		case "balloon", "cpu-config", "memory-hotplug", "mmds-config":
			if value != nil {
				return ErrSuspension
			}
		case "pmem":
			if value != nil && !reflect.DeepEqual(value, []any{}) {
				return ErrSuspension
			}
		default:
			return ErrSuspension
		}
	}
	var expected map[string]any
	raw, err := json.Marshal(source.Plan.BootConfig)
	if err != nil || json.Unmarshal(raw, &expected) != nil {
		return ErrSuspension
	}
	if !snapshotConfigContains(actual, expected) {
		return ErrSuspension
	}
	drives, ok := actual["drives"].([]any)
	expectedDrives, expectedOK := expected["drives"].([]any)
	if !ok || !expectedOK || !matchesLaunchStorage(source.Plan) || len(drives) != len(expectedDrives) {
		return ErrSuspension
	}
	return nil
}
func snapshotConfigContains(actual, expected any) bool {
	switch want := expected.(type) {
	case map[string]any:
		got, ok := actual.(map[string]any)
		if !ok {
			return false
		}
		for key, value := range want {
			if !snapshotConfigContains(got[key], value) {
				return false
			}
		}
		return true
	case []any:
		got, ok := actual.([]any)
		if !ok || len(got) != len(want) {
			return false
		}
		for i, value := range want {
			if !snapshotConfigContains(got[i], value) {
				return false
			}
		}
		return true
	default:
		return reflect.DeepEqual(actual, expected)
	}
}
func snapshotCompatibility(source LaunchAttempt, devices []byte) (SnapshotCompatibility, error) {
	var c SnapshotCompatibility
	var uname unix.Utsname
	if err := unix.Uname(&uname); err != nil {
		return c, err
	}
	cpu, err := os.ReadFile("/proc/cpuinfo")
	if err != nil {
		return c, err
	}
	lines := []string{}
	for line := range strings.SplitSeq(string(cpu), "\n") {
		key, value, found := strings.Cut(line, ":")
		if !found {
			continue
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		switch key {
		case "vendor_id", "cpu family", "model", "model name", "stepping", "microcode", "flags", "Features", "CPU implementer", "CPU architecture", "CPU variant", "CPU part", "CPU revision", "Hardware", "Model":
			lines = append(lines, key+":"+value)
		}
	}
	if len(lines) == 0 {
		return c, ErrSuspension
	}
	slices.Sort(lines)
	lines = slices.Compact(lines)
	config, err := json.Marshal(source.Plan.BootConfig)
	if err != nil {
		return c, err
	}
	c = SnapshotCompatibility{Architecture: runtime.GOARCH, HostKernel: unix.ByteSliceToString(uname.Release[:]), CPUSHA256: digest([]byte(strings.Join(lines, "\n"))), VMMSHA256: source.Plan.VMM.ManifestSHA256, KernelSHA256: source.Plan.Kernel.ManifestSHA256, ConfigSHA256: digest(config), DevicesSHA256: digest(devices), GuestProtocol: source.Process.GuestProtocol, GuestBootID: source.Process.GuestBootID, MemoryBytes: int64(source.Plan.Spec.MemoryMiB) << 20}
	c.StorageSHA256 = layoutDigest(source.Plan.StorageLayout)
	return c, nil
}
func (n nativeSnapshots) Terminate(ctx context.Context, source LaunchAttempt, artifacts SnapshotArtifacts) (ProcessRetirementProof, error) {
	if err := n.Verify(ctx, source, artifacts); err != nil {
		return ProcessRetirementProof{}, err
	}
	unit, _, err := n.retirementUnit(ctx, source)
	if err != nil {
		return ProcessRetirementProof{}, err
	}
	if unit.active {
		api, err := n.openAPI(ctx, source)
		if err != nil {
			return ProcessRetirementProof{}, err
		}
		state, err := api.state(ctx)
		api.close()
		if err != nil || state != "Paused" {
			return ProcessRetirementProof{}, errors.Join(ErrSuspension, err)
		}
	}
	return n.Retire(ctx, source, true)
}

func (n nativeSnapshots) Capture(ctx context.Context, source LaunchAttempt, capture MemoryCapture, reservations []LaunchAttempt) (SnapshotArtifacts, error) {
	var item SnapshotArtifacts
	if capture.Stage != "planned" && capture.Stage != "ready" || capture.MachineID != source.MachineID || !importIDPattern.MatchString(capture.ID) || !importIDPattern.MatchString(capture.SuspensionID) {
		return item, ErrSuspension
	}
	root, err := n.captureDirectory(capture.ID)
	if err != nil {
		return item, err
	}
	defer func() { _ = root.Close() }()
	if item, err := readSnapshotReceipt(root); err == nil {
		if err := n.Verify(ctx, source, item); err != nil {
			return item, err
		}
		if item.ID != capture.ID || item.SuspensionID != capture.SuspensionID {
			return item, ErrSuspension
		}
		return item, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return item, err
	}
	entries, err := identityDirectoryNames(root)
	if err != nil {
		return item, err
	}
	if len(entries) != 0 {
		return item, errSnapshotUnacknowledged
	}
	jail, err := os.OpenRoot(source.Plan.JailRoot)
	if err != nil {
		return item, err
	}
	defer func() { _ = jail.Close() }()
	for _, name := range []string{captureMemoryName(capture.ID), captureStateName(capture.ID)} {
		if _, err := jail.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			return item, errors.Join(errSnapshotUnacknowledged, err)
		}
	}
	if err := snapshotRoom(root, int64(source.Plan.Spec.MemoryMiB)<<20); err != nil {
		return item, err
	}
	boot, err := n.admitMemory(ctx, 0, captureAdmission(source, reservations))
	if err != nil {
		if !errors.Is(err, ErrLaunchMemory) {
			err = errors.Join(ErrLaunchMemory, err)
		}
		return item, err
	}
	if boot != source.HostBootID {
		return item, errors.Join(ErrLaunchMemory, errors.New("the host rebooted after the source launched"))
	}
	api, err := n.openAPI(ctx, source)
	if err != nil {
		return item, err
	}
	defer api.close()
	if err := api.captureMemoryLimit(); err != nil {
		return item, err
	}
	devices, err := api.request(ctx, http.MethodGet, "/vm/config", nil)
	if err != nil {
		return item, err
	}
	if err := expectedSnapshotConfig(source, devices); err != nil {
		return item, err
	}
	compatibility, err := snapshotCompatibility(source, devices)
	if err != nil {
		return item, err
	}
	for _, name := range []string{captureMemoryName(capture.ID), captureStateName(capture.ID)} {
		file, err := jail.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_RDWR|unix.O_NOFOLLOW, 0o600)
		if err != nil {
			return item, err
		}
		err = file.Chown(int(source.Plan.Identity.UID), int(source.Plan.Identity.GID))
		err = errors.Join(err, file.Close())
		if err != nil {
			return item, err
		}
	}
	if _, err := api.request(ctx, http.MethodPatch, "/vm", map[string]string{"state": "Paused"}); err != nil {
		return item, err
	}
	if state, err := api.state(ctx); err != nil || state != "Paused" {
		return item, errors.Join(ErrSuspension, err)
	}
	if _, err := api.request(ctx, http.MethodPut, "/snapshot/create", map[string]any{"snapshot_type": "Full", "snapshot_path": "/" + captureStateName(capture.ID), "mem_file_path": "/" + captureMemoryName(capture.ID), "sync_snapshot_files": true}); err != nil {
		return item, err
	}
	if state, err := api.state(ctx); err != nil || state != "Paused" {
		return item, errors.Join(ErrSuspension, err)
	}
	after, err := api.request(ctx, http.MethodGet, "/vm/config", nil)
	if err != nil || digest(after) != compatibility.DevicesSHA256 {
		return item, errors.Join(ErrSuspension, err)
	}
	memory, err := sealSnapshotFile(ctx, jail, captureMemoryName(capture.ID), root, "memory", source.Plan.Identity, compatibility.MemoryBytes, compatibility.MemoryBytes)
	if err != nil {
		return item, err
	}
	state, err := sealSnapshotFile(ctx, jail, captureStateName(capture.ID), root, "state", source.Plan.Identity, 1, 64<<20)
	if err != nil {
		return item, err
	}
	format := 1
	if source.Plan.StorageLayout != nil {
		format = 2
	}
	item = SnapshotArtifacts{Format: format, SuspensionID: capture.SuspensionID, ID: capture.ID, MachineID: source.MachineID, SourceID: source.ID, HostBootID: source.HostBootID, InvocationID: api.unit.invocation, PID: api.unit.pid, Compatibility: compatibility, Memory: memory, State: state, CapturedAt: time.Now().UTC()}
	if err := validateSnapshotArtifacts(item); err != nil {
		return item, err
	}
	if err := writeSnapshotReceipt(root, item); err != nil {
		return item, err
	}
	return item, nil
}

func (n nativeSnapshots) ResumeSource(ctx context.Context, source LaunchAttempt) error {
	api, err := n.openAPI(ctx, source)
	if err != nil {
		return err
	}
	defer api.close()
	state, err := api.state(ctx)
	if err != nil {
		return err
	}
	if state == "Paused" {
		if _, err := api.request(ctx, http.MethodPatch, "/vm", map[string]string{"state": "Resumed"}); err != nil {
			return err
		}
	}
	for {
		observed, err := n.Observe(ctx, source)
		if err == nil && observed.ControlReady && observed.GuestBootID == source.Process.GuestBootID && observed.InvocationID == source.Process.InvocationID {
			return nil
		}
		timer := time.NewTimer(100 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return errors.Join(ErrSuspension, ctx.Err())
		case <-timer.C:
		}
	}
}
