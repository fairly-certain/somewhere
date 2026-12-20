package machined

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/runtime/internal/guestcontrol"
	"github.com/fairly-certain/somewhere/runtime/internal/runtimeimage"
	"golang.org/x/sys/unix"
)

type nativeLauncher struct {
	directory string
	runner    runner.Runner
	verified  *verifiedSnapshotCache
}

func nativeLaunchHost(directory string) launchHost {
	return nativeLauncher{directory: directory, runner: runner.ExecRunner{}, verified: newVerifiedSnapshotCache()}
}

func (n nativeLauncher) VerifyArtifacts(ctx context.Context, descriptions []runtimeimage.Description) error {
	for _, description := range descriptions {
		if err := verifyStoredArtifact(ctx, n.directory, description); err != nil {
			return err
		}
	}
	return nil
}

func currentHostBootID() (string, error) {
	data, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return "", err
	}
	id := strings.TrimSpace(string(data))
	if !bootIDPattern.MatchString(id) {
		return "", errors.New("invalid host boot identity")
	}
	return id, nil
}

func (n nativeLauncher) validate(attempt LaunchAttempt) error {
	p := attempt.Plan
	if !p.PoolName.valid() || p.StorageLayout != nil && (!matchesLaunchStorage(p) || !matchesLaunchDevicePolicy(p)) {
		return ErrLaunchConflict
	}
	jail := filepath.Join(n.directory, "j", "firecracker", attempt.ID, "root")
	if !importIDPattern.MatchString(attempt.ID) || !importIDPattern.MatchString(attempt.MachineID) || (attempt.Mode != canaryMode && attempt.Mode != machineMode && attempt.Mode != portableRestoreMode) || p.ReviewID != attempt.ID || p.MachineID != attempt.MachineID || p.JailRoot != jail || p.APISocket != filepath.Join(jail, "a.sock") || p.VSockSocket != filepath.Join(jail, "v.sock") || p.UnitName != "forge-vm-"+attempt.MachineID+"-"+attempt.ID+".service" || p.Root.MachineID != attempt.MachineID || p.Identity.MachineID != attempt.MachineID || !bootIDPattern.MatchString(attempt.HostBootID) {
		return ErrLaunchConflict
	}
	copied := (p.Spec.Purpose == PortableRestorePurpose || p.Spec.Purpose == GenerationClonePurpose || p.Spec.Purpose == BaseVerificationPurpose && p.Spec.GenerationID != "" && p.StorageLayout != nil) && p.Spec.GuestIdentity == 1
	builder := p.Spec.Purpose == BaseBuilderPurpose && p.Spec.GuestIdentity == 0 && validBuilderStorageBootArguments(p)
	if attempt.Mode == portableRestoreMode && (p.Network != nil || !copied && !builder) {
		return ErrLaunchConflict
	}
	return validateLaunchNIC(attempt)
}

type unitObservation struct {
	active, pending    bool
	invocation, cgroup string
	pid                uint32
	memory             uint64
	memoryKnown        bool
}

func (n nativeLauncher) unit(ctx context.Context, attempt LaunchAttempt) (unitObservation, error) {
	if err := n.validate(attempt); err != nil {
		return unitObservation{}, err
	}
	// A planned attempt has no unit yet, and a terminal attempt's unit may have
	// been cleaned away: both read as not loaded below, which is inactive. Any
	// other attempt without its unit is a fault to report, not an observation.
	if err := n.checkUnitFile(attempt); err != nil {
		if !errors.Is(err, os.ErrNotExist) || (attempt.Stage != "planned" && !launchTerminal(attempt.Stage)) {
			return unitObservation{}, err
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	result, commandErr := n.runner.Run(ctx, runner.Command{Name: "/usr/bin/systemctl", Args: []string{"show", "--no-pager", "--property=LoadState,ActiveState,SubState,MainPID,InvocationID,ControlGroup,MemoryCurrent,Job", "--", attempt.Plan.UnitName}, Env: map[string]string{"LC_ALL": "C"}})
	observation, err := parseSystemdUnit(result.Stdout, commandErr, attempt)
	if err != nil {
		return unitObservation{}, err
	}
	if err := checkUnitCgroupEmpty(observation); err != nil {
		return unitObservation{}, err
	}
	return observation, nil
}

func checkUnitCgroupEmpty(observation unitObservation) error {
	if !observation.active && observation.cgroup != "" {
		events, err := os.ReadFile(filepath.Join("/sys/fs/cgroup", observation.cgroup, "cgroup.events"))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err == nil && !strings.Contains("\n"+string(events), "\npopulated 0\n") {
			return errors.New("inactive unit still has processes")
		}
	}
	return nil
}

func parseSystemdUnit(data []byte, commandErr error, attempt LaunchAttempt) (unitObservation, error) {
	properties := make(map[string]string)
	for line := range strings.SplitSeq(strings.TrimSpace(string(data)), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return unitObservation{}, errors.New("invalid systemd observation")
		}
		if _, duplicate := properties[key]; duplicate {
			return unitObservation{}, errors.New("ambiguous systemd observation")
		}
		properties[key] = value
	}
	return parseSystemdProperties(properties, commandErr, attempt)
}

func parseSystemdProperties(properties map[string]string, commandErr error, attempt LaunchAttempt) (unitObservation, error) {
	if commandErr != nil && properties["LoadState"] != "not-found" {
		return unitObservation{}, errors.New("cannot inspect the machine unit")
	}
	pid, err := strconv.ParseUint(properties["MainPID"], 10, 32)
	if err != nil {
		return unitObservation{}, err
	}
	job, hasJob := properties["Job"]
	if !hasJob {
		return unitObservation{}, errors.New("systemd job state is missing")
	}
	queued := job != "" && job != "0"
	if pid > math.MaxInt32 {
		return unitObservation{}, errors.New("invalid systemd main PID")
	}
	// A unit systemd does not know, with no process and no job, is the
	// inactive observation for an attempt not yet launched or already ended.
	if properties["LoadState"] == "not-found" && pid == 0 && !queued && (attempt.Stage == "planned" || launchTerminal(attempt.Stage)) {
		return unitObservation{}, nil
	}
	if properties["LoadState"] != "loaded" {
		return unitObservation{}, errors.New("machine unit is not loaded")
	}
	cgroup := properties["ControlGroup"]
	if cgroup != "" && cgroup != "/system.slice/"+attempt.Plan.UnitName {
		return unitObservation{}, errors.New("machine cgroup differs from its unit")
	}
	invocation := properties["InvocationID"]
	if invocation != "" && !importIDPattern.MatchString(invocation) {
		return unitObservation{}, errors.New("invalid unit invocation identity")
	}
	if attempt.Process.InvocationID != "" && invocation != "" && attempt.Process.InvocationID != invocation {
		return unitObservation{}, errors.New("unit invocation changed")
	}
	// A queued start may still report inactive with no PID. It retains the
	// writer reservation until the job finishes and the unit is observed again.
	if queued {
		return unitObservation{active: true, pending: true, pid: uint32(pid), cgroup: cgroup, invocation: invocation}, nil
	}
	state := properties["ActiveState"]
	if (state == "inactive" || state == "failed") && pid == 0 {
		return unitObservation{cgroup: cgroup}, nil
	}
	observation := unitObservation{pending: state == "activating" || state == "deactivating", active: true, cgroup: cgroup, pid: uint32(pid), invocation: properties["InvocationID"]}
	if !observation.pending && (state != "active" || pid == 0 || cgroup == "" || !importIDPattern.MatchString(observation.invocation)) {
		return unitObservation{}, errors.New("incomplete running unit identity")
	}
	if attempt.Process.InvocationID != "" && observation.invocation != "" && attempt.Process.InvocationID != observation.invocation {
		return unitObservation{}, errors.New("unit invocation changed")
	}
	if properties["MemoryCurrent"] != "[not set]" && properties["MemoryCurrent"] != "" {
		observation.memory, err = strconv.ParseUint(properties["MemoryCurrent"], 10, 64)
		if err != nil {
			return unitObservation{}, err
		}
		observation.memoryKnown = true
	}
	return observation, nil
}

func (n nativeLauncher) Admit(ctx context.Context, spec MachineSpec, reservations []LaunchAttempt) (string, error) {
	return n.admitMemory(ctx, (uint64(spec.MemoryMiB)+vmmOverheadMiB)<<20, reservations)
}

func (n nativeLauncher) admitMemory(ctx context.Context, needed uint64, reservations []LaunchAttempt) (string, error) {
	bootID, err := currentHostBootID()
	if err != nil {
		return "", err
	}
	if err := checkLaunchHost(); err != nil {
		return "", err
	}
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return "", err
	}
	available, err := availableHostMemory(data)
	if err != nil {
		return "", err
	}
	commitments, err := n.memoryCommitments(ctx, bootID, reservations)
	if err != nil {
		return "", err
	}
	if err := admitHostMemory(available, needed, commitments); err != nil {
		return "", err
	}

	return bootID, nil
}

func (n nativeLauncher) memoryCommitments(ctx context.Context, bootID string, reservations []LaunchAttempt) ([]memoryCommitment, error) {
	var commitments []memoryCommitment
	var session *systemdSession
	dbusAttempted := false
	defer func() {
		if session != nil {
			session.close()
		}
	}()
	for _, attempt := range reservations {
		if attempt.HostBootID != bootID {
			continue
		}
		commitment := attemptCommitment(attempt)
		if attempt.Stage == "preparing" {
			commitments = append(commitments, commitment)
			continue
		}
		unit, err := n.observeUnitDBus(ctx, attempt, &session, &dbusAttempted)
		if errors.Is(err, errSystemdDBusUnavailable) {
			unit, err = n.unit(ctx, attempt)
		}
		if err != nil {
			return nil, err
		}
		// An unmeasured unit has Current 0, so its full limit stays committed.
		commitment.Current, commitment.Measured = unit.memory, unit.memoryKnown
		commitments = append(commitments, commitment)
	}
	return commitments, nil
}

// observeUnitDBus queries systemd directly over the system bus, preserving full
// unit lifecycle, job, invocation, and memory checks without forking systemctl.
// It returns errSystemdDBusUnavailable when D-Bus cannot be used (or when a
// non-ExecRunner test double is configured) so the caller falls back to n.unit.
func (n nativeLauncher) observeUnitDBus(ctx context.Context, attempt LaunchAttempt, session **systemdSession, attempted *bool) (unitObservation, error) {
	if _, isExec := n.runner.(runner.ExecRunner); !isExec {
		return unitObservation{}, errSystemdDBusUnavailable
	}
	if err := n.validate(attempt); err != nil {
		return unitObservation{}, err
	}
	if err := n.checkUnitFile(attempt); err != nil {
		if !errors.Is(err, os.ErrNotExist) || (attempt.Stage != "planned" && !launchTerminal(attempt.Stage)) {
			return unitObservation{}, err
		}
	}
	if !*attempted {
		*attempted = true
		opened, err := openSystemdDBus(ctx)
		if err != nil {
			return unitObservation{}, err
		}
		*session = opened
	}
	if *session == nil {
		return unitObservation{}, errSystemdDBusUnavailable
	}
	return (*session).observeUnit(ctx, attempt)
}

// attemptCommitment is the RAM an admitted attempt may still claim: its
// guest memory and VMM overhead, plus any snapshot reservation. A planned
// attempt has no unit and no process yet. Its snapshot reservation keeps the
// saved RAM on disk for the resume; it is not host memory. A refused plan is
// retryable, and its retry is admitted again for the RAM it restores, so a plan
// holds what a retry would need and no more.
func attemptCommitment(attempt LaunchAttempt) memoryCommitment {
	limit := (uint64(attempt.Plan.Spec.MemoryMiB) + vmmOverheadMiB) << 20
	if attempt.Stage != "planned" {
		limit += attempt.SnapshotReservationBytes
	}
	return memoryCommitment{Machine: attempt.Plan.Spec.Name, Stage: attempt.Stage, Limit: limit}
}

// resumeAdmission admits a planned resume once, as the RAM it restores plus
// VMM overhead. Its own attempt is not also an outstanding commitment.
func resumeAdmission(attempt LaunchAttempt, reservations []LaunchAttempt) (uint64, []LaunchAttempt) {
	others := slices.DeleteFunc(slices.Clone(reservations), func(a LaunchAttempt) bool { return a.ID == attempt.ID })
	return (uint64(attempt.Plan.Spec.MemoryMiB) + vmmOverheadMiB) << 20, others
}

// captureAdmission drops the captured source's own snapshot reservation. The
// capture writes the guest's RAM to a file on disk: the VMM keeps its resident
// memory, and the written pages are reclaimable page cache. The source stays
// committed at its launch limit, as it runs until the capture pauses it.
func captureAdmission(source LaunchAttempt, reservations []LaunchAttempt) []LaunchAttempt {
	result := slices.Clone(reservations)
	for i := range result {
		if result[i].ID == source.ID {
			result[i].SnapshotReservationBytes = 0
		}
	}
	return result
}

// memoryCommitment is one retained boot's RAM limit, including any snapshot
// reservation, and its measured current charge when systemd reports one.
type memoryCommitment struct {
	Machine, Stage string
	Limit, Current uint64
	Measured       bool
}

const hostMemoryReserve uint64 = 2 << 30

func admitHostMemory(available, needed uint64, commitments []memoryCommitment) error {
	if available < hostMemoryReserve || needed > available-hostMemoryReserve {
		return memoryRefusal(available, needed, commitments)
	}
	budget := available - hostMemoryReserve - needed
	for _, commitment := range commitments {
		if commitment.Current >= commitment.Limit {
			continue
		}
		debt := commitment.Limit - commitment.Current
		if debt > budget {
			return memoryRefusal(available, needed, commitments)
		}
		budget -= debt
	}
	return nil
}

// memoryRefusal names the numbers behind a refusal: host headroom, the
// reserve, the request and each commitment's limit and current charge, the
// largest outstanding commitment first.
func memoryRefusal(available, needed uint64, commitments []memoryCommitment) error {
	ordered := slices.Clone(commitments)
	outstanding := func(c memoryCommitment) uint64 { return c.Limit - min(c.Current, c.Limit) }
	slices.SortStableFunc(ordered, func(a, b memoryCommitment) int { return cmp.Compare(outstanding(b), outstanding(a)) })
	var total uint64
	parts := make([]string, 0, len(ordered))
	for _, c := range ordered {
		total += outstanding(c)
		current := "unmeasured"
		if c.Measured {
			current = gibText(c.Current)
		}
		name := c.Machine
		if name == "" {
			name = "unnamed"
		}
		parts = append(parts, fmt.Sprintf("%s %s limit %s current %s", name, c.Stage, gibText(c.Limit), current))
	}
	detail := fmt.Sprintf("available %s, reserve %s, needed %s, outstanding commitments %s", gibText(available), gibText(hostMemoryReserve), gibText(needed), gibText(total))
	if len(parts) > 0 {
		detail += " (" + strings.Join(parts, "; ") + ")"
	}
	return fmt.Errorf("%w: %s", ErrLaunchMemory, detail)
}

func gibText(bytes uint64) string {
	return strconv.FormatFloat(float64(bytes)/(1<<30), 'f', 2, 64) + " GiB"
}

func availableHostMemory(data []byte) (uint64, error) {
	for line := range strings.SplitSeq(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 3 || fields[0] != "MemAvailable:" {
			continue
		}
		value, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil || fields[2] != "kB" || value > 1<<42 {
			return 0, errors.New("invalid host memory observation")
		}
		return value << 10, nil
	}
	return 0, errors.New("host does not report MemAvailable")
}

func checkLaunchHost() error {
	var stat unix.Statfs_t
	if err := unix.Statfs("/sys/fs/cgroup", &stat); err != nil {
		return err
	}
	if stat.Type != unix.CGROUP2_SUPER_MAGIC {
		return errors.New("a unified cgroup v2 host is required")
	}
	controllers, err := os.ReadFile("/sys/fs/cgroup/cgroup.controllers")
	if err != nil {
		return err
	}
	for _, controller := range []string{"cpu", "memory"} {
		if !strings.Contains(" "+strings.TrimSpace(string(controllers))+" ", " "+controller+" ") {
			return errors.New("cgroup v2 CPU and memory controllers are required")
		}
	}
	file, err := os.OpenFile("/dev/kvm", os.O_RDWR|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	version, err := unix.IoctlRetInt(int(file.Fd()), 0xae00) // KVM_GET_API_VERSION, linux/kvm.h.
	if err != nil {
		return err
	}
	if version != 12 {
		return errors.New("unsupported KVM API version")
	}
	return nil
}

func (n nativeLauncher) Start(ctx context.Context, attempt LaunchAttempt) error {
	if err := n.verifyJail(ctx, attempt, jailBeforeLaunch); err != nil {
		return err
	}
	if err := n.verifyBootSupervisor(ctx, attempt); err != nil {
		return err
	}
	if err := n.checkUnitFile(attempt); err != nil {
		return err
	}
	unit, err := n.unit(ctx, attempt)
	if err != nil {
		return err
	}
	if unit.active {
		return errors.New("refusing to activate an existing process")
	}
	if network := attempt.Plan.Network; network != nil {
		host := nativeNetwork{runner: n.runner}
		if err := host.InspectBridge(ctx, network.Topology, network.Leases); err != nil {
			return err
		}
		if err := host.InspectTap(ctx, network.Topology, network.Lease); err != nil {
			return err
		}
		dns, err := (nativeNetworkServiceHost{directory: n.directory, runner: n.runner}).Inspect(ctx, network.DNS)
		if err != nil || dns.ConfigSHA256 != network.DNS.ConfigSHA256 {
			return ErrNetworkUnavailable
		}
		policy, err := (nativeFirewall{runner: n.runner}).Inspect(ctx, network.Firewall)
		if err != nil || policy != network.Firewall.PolicySHA256 {
			return ErrNetworkUnavailable
		}
		route, err := resolverPlan(network.Topology, network.DNS)
		if err != nil {
			return err
		}
		observed, err := (nativeResolver{runner: n.runner}).Inspect(ctx, route, network.Topology, network.Leases)
		if err != nil || observed.DNSGeneration != route.DNSGeneration {
			return ErrNetworkUnavailable
		}
	}
	_, err = n.runner.Run(ctx, runner.Command{Name: "/usr/bin/systemctl", Args: []string{"start", "--", attempt.Plan.UnitName}, Env: map[string]string{"LC_ALL": "C"}})
	if err != nil {
		return fmt.Errorf("unit activation result is uncertain: %w", err)
	}
	return nil
}

func (n nativeLauncher) Observe(ctx context.Context, attempt LaunchAttempt) (LaunchObservation, error) {
	if err := n.validate(attempt); err != nil {
		return LaunchObservation{}, err
	}
	bootID, err := currentHostBootID()
	if err != nil {
		return LaunchObservation{}, err
	}
	if bootID != attempt.HostBootID {
		return LaunchObservation{Inactive: true, Reason: "host-rebooted"}, nil
	}
	unit, err := n.unit(ctx, attempt)
	if err != nil {
		return LaunchObservation{}, err
	}
	if !unit.active {
		return LaunchObservation{Inactive: true, Reason: "unit-inactive"}, nil
	}
	observation := LaunchObservation{PID: unit.pid, InvocationID: unit.invocation}
	if unit.memoryKnown {
		observation.MemoryCurrentBytes = &unit.memory
	}
	if unit.pending {
		return observation, nil
	}
	fd, err := unix.PidfdOpen(int(unit.pid), 0)
	if err != nil {
		return LaunchObservation{}, err
	}
	defer func() { _ = unix.Close(fd) }()
	if err := n.checkVMM(ctx, attempt, unit, fd); err != nil {
		return LaunchObservation{}, err
	}
	probe, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	connection, err := dialSupervised(probe, attempt.Plan.VSockSocket, attempt.Plan.Identity.UID, unit, fd)
	if err != nil {
		return observation, nil
	}
	connection, err = guestcontrol.ConnectVSock(probe, connection)
	if err != nil {
		return observation, nil
	}
	result, err := guestcontrol.Execute(probe, connection, guestcontrol.Request{Method: "ping"}, guestcontrol.Streams{})
	if err != nil {
		return observation, nil
	}
	if err := liveProcess(fd); err != nil {
		return LaunchObservation{}, err
	}
	observation.ControlReady = true
	observation.GuestBootID, observation.GuestVersion, observation.GuestProtocol = result.Ready.BootID, result.Ready.Version, result.Ready.Protocol
	return observation, nil
}

func liveProcess(fd int) error {
	if fd < 0 || fd > math.MaxInt32 {
		return errors.New("invalid process handle")
	}
	events := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	count, err := unix.Poll(events, 0)
	if err != nil {
		return err
	}
	if count != 0 {
		return errors.New("supervised process has exited")
	}
	return nil
}

func dialSupervised(ctx context.Context, socket string, uid uint32, unit unitObservation, pidfd int) (net.Conn, error) {
	if err := liveProcess(pidfd); err != nil {
		return nil, err
	}
	connection, err := (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "unix", socket)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (net.Conn, error) { _ = connection.Close(); return nil, err }
	unixConnection, ok := connection.(*net.UnixConn)
	if !ok {
		return fail(errors.New("VMM requires a Unix peer"))
	}
	raw, err := unixConnection.SyscallConn()
	if err != nil {
		return fail(err)
	}
	var credentials *unix.Ucred
	var credentialErr error
	if err := raw.Control(func(fd uintptr) {
		credentials, credentialErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return fail(err)
	}
	if credentialErr != nil {
		return fail(credentialErr)
	}
	if credentials.Uid != uid || int64(credentials.Pid) != int64(unit.pid) {
		return fail(errors.New("VMM socket peer differs from its unit"))
	}
	cgroups, err := os.ReadFile("/proc/" + strconv.FormatUint(uint64(unit.pid), 10) + "/cgroup")
	if err != nil {
		return fail(err)
	}
	if string(cgroups) != "0::"+unit.cgroup+"\n" {
		return fail(errors.New("VMM peer is outside its recorded cgroup"))
	}
	if err := liveProcess(pidfd); err != nil {
		return fail(err)
	}
	return connection, nil
}

func (n nativeLauncher) checkVMM(ctx context.Context, attempt LaunchAttempt, unit unitObservation, fd int) error {
	transport := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return dialSupervised(ctx, attempt.Plan.APISocket, attempt.Plan.Identity.UID, unit, fd)
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: time.Second, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://vmm/", nil)
	if err != nil {
		return err
	}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return errors.New("VMM identity request failed")
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, 16385))
	if err != nil || len(data) > 16384 {
		return errors.New("invalid VMM identity response")
	}
	var info struct {
		App     string `json:"app_name"`
		ID      string `json:"id"`
		State   string `json:"state"`
		Version string `json:"vmm_version"`
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	if err := decoder.Decode(&info); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return errors.New("ambiguous VMM identity response")
	}
	if info.App != "Firecracker" || info.ID != attempt.ID || info.Version != attempt.Plan.VMM.RuntimeVersion || info.State != "Running" {
		return errors.New("VMM identity, version or running state differs")
	}
	return liveProcess(fd)
}

func (n nativeLauncher) Stop(ctx context.Context, attempt LaunchAttempt, force bool) error {
	if force {
		if err := n.validate(attempt); err != nil {
			return err
		}
		bootID, err := currentHostBootID()
		if err != nil {
			return err
		}
		if bootID != attempt.HostBootID {
			return nil
		}
		unit, err := n.unit(ctx, attempt)
		if err != nil {
			return err
		}
		if !unit.active {
			return nil
		}
		_, err = n.runner.Run(ctx, runner.Command{Name: "/usr/bin/systemctl", Args: []string{"stop", "--", attempt.Plan.UnitName}, Env: map[string]string{"LC_ALL": "C"}})
		return err
	}
	observation, err := n.Observe(ctx, attempt)
	if err != nil {
		return err
	}
	if observation.Inactive {
		return nil
	}
	if attempt.Process.GuestBootID != "" && observation.GuestBootID != attempt.Process.GuestBootID {
		return ErrLaunchConflict
	}
	if observation.GuestBootID == "" {
		return errors.New("guest control is not ready for graceful stop")
	}
	unit, err := n.unit(ctx, attempt)
	if err != nil {
		return err
	}
	fd, err := unix.PidfdOpen(int(unit.pid), 0)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	connection, err := dialSupervised(ctx, attempt.Plan.VSockSocket, attempt.Plan.Identity.UID, unit, fd)
	if err != nil {
		return err
	}
	connection, err = guestcontrol.ConnectVSock(ctx, connection)
	if err != nil {
		return err
	}
	result, err := guestcontrol.Execute(ctx, connection, guestcontrol.Request{Method: "exec", User: "root", Argv: []string{"/usr/bin/systemctl", "reboot"}}, guestcontrol.Streams{})
	// A graceful reboot may close vsock before its exit frame. Its result is
	// always decided by subsequent unit/cgroup observation, never by the RPC.
	if err != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	if err == nil && result.ExitCode != 0 {
		return errors.New("guest refused graceful reboot")
	}
	return nil
}

// OpenControl opens a fresh connection only to this attempt's supervised VMM.
// The caller binds the command to its last verified guest boot before execution.
func (n nativeLauncher) OpenControl(ctx context.Context, attempt LaunchAttempt) (net.Conn, error) {
	if err := n.validate(attempt); err != nil {
		return nil, err
	}
	bootID, err := currentHostBootID()
	if err != nil {
		return nil, err
	}
	if bootID != attempt.HostBootID {
		return nil, ErrGuestUnavailable
	}
	// Fast path: verify live systemd unit state (including ActiveState, Job,
	// InvocationID, MainPID, ControlGroup) over D-Bus without spawning
	// systemctl show, then verify SO_PEERCRED and Firecracker identity.
	// Only fall back to systemctl show when D-Bus is unavailable.
	if attempt.Process.PID > 0 && importIDPattern.MatchString(attempt.Process.InvocationID) {
		conn, handled, err := n.openControlFast(ctx, attempt)
		if handled {
			return conn, err
		}
	}
	unit, err := n.unit(ctx, attempt)
	if err != nil {
		return nil, err
	}
	if !unit.active || unit.pending {
		return nil, ErrGuestUnavailable
	}
	fd, err := unix.PidfdOpen(int(unit.pid), 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = unix.Close(fd) }()
	if err := n.checkVMM(ctx, attempt, unit, fd); err != nil {
		return nil, err
	}
	connection, err := dialSupervised(ctx, attempt.Plan.VSockSocket, attempt.Plan.Identity.UID, unit, fd)
	if err != nil {
		return nil, err
	}
	return guestcontrol.ConnectVSock(ctx, connection)
}

func (n nativeLauncher) openControlFast(ctx context.Context, attempt LaunchAttempt) (net.Conn, bool, error) {
	var session *systemdSession
	attempted := false
	defer func() {
		if session != nil {
			session.close()
		}
	}()
	unit, err := n.observeUnitDBus(ctx, attempt, &session, &attempted)
	if errors.Is(err, errSystemdDBusUnavailable) {
		return nil, false, nil
	}
	if err != nil {
		return nil, true, err
	}
	if !unit.active || unit.pending {
		return nil, true, ErrGuestUnavailable
	}
	fd, err := unix.PidfdOpen(int(unit.pid), 0)
	if err != nil {
		return nil, true, err
	}
	defer func() { _ = unix.Close(fd) }()
	if err := n.checkVMM(ctx, attempt, unit, fd); err != nil {
		return nil, true, err
	}
	connection, err := dialSupervised(ctx, attempt.Plan.VSockSocket, attempt.Plan.Identity.UID, unit, fd)
	if err != nil {
		return nil, true, err
	}
	conn, err := guestcontrol.ConnectVSock(ctx, connection)
	if err != nil {
		return nil, true, err
	}
	return conn, true, nil
}
