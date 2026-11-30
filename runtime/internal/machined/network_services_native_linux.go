package machined

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"golang.org/x/sys/unix"
)

type nativeNetworkServiceHost struct {
	directory string
	runner    runner.Runner
}

func nativeNetworkServices(directory string) networkServicesHost {
	return nativeNetworkServiceHost{directory: directory, runner: runner.ExecRunner{}}
}

type networkServiceUnit struct {
	loaded, pending, active bool
	pid                     uint32
	invocation              string
}

func parseNetworkServiceUnit(data []byte, commandErr error, unitName string) (networkServiceUnit, error) {
	properties := map[string]string{}
	for line := range strings.SplitSeq(strings.TrimSpace(string(data)), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return networkServiceUnit{}, errors.New("invalid network service observation")
		}
		if _, exists := properties[key]; exists {
			return networkServiceUnit{}, errors.New("ambiguous network service observation")
		}
		properties[key] = value
	}
	pid, err := strconv.ParseUint(properties["MainPID"], 10, 31)
	if err != nil {
		return networkServiceUnit{}, err
	}
	job, ok := properties["Job"]
	if !ok {
		return networkServiceUnit{}, errors.New("network service job state is missing")
	}
	pending := job != "" && job != "0" || properties["ActiveState"] == "activating" || properties["ActiveState"] == "deactivating"
	if properties["LoadState"] == "not-found" && pid == 0 && !pending {
		return networkServiceUnit{}, nil
	}
	_, hasDropIns := properties["DropInPaths"]
	if commandErr != nil || !hasDropIns || properties["LoadState"] != "loaded" || properties["FragmentPath"] != filepath.Join(launchUnitDirectory, unitName) || properties["DropInPaths"] != "" {
		return networkServiceUnit{}, errors.New("network service unit is unavailable or overridden")
	}
	group := properties["ControlGroup"]
	if group != "" && group != "/system.slice/"+unitName {
		return networkServiceUnit{}, errors.New("network service cgroup differs")
	}
	invocation := properties["InvocationID"]
	if invocation != "" && !importIDPattern.MatchString(invocation) {
		return networkServiceUnit{}, errors.New("invalid network service invocation")
	}
	state := properties["ActiveState"]
	if !pending && state != "active" && state != "inactive" && state != "failed" {
		return networkServiceUnit{}, errors.New("unknown network service state")
	}
	active := state == "active"
	if active && (pid == 0 || invocation == "" || group == "") {
		return networkServiceUnit{}, errors.New("incomplete network service identity")
	}
	if !active && !pending && pid != 0 {
		return networkServiceUnit{}, errors.New("inactive network service retains a process")
	}
	return networkServiceUnit{loaded: true, pending: pending, active: active, pid: uint32(pid), invocation: invocation}, nil
}
func (n nativeNetworkServiceHost) unit(ctx context.Context, plan NetworkServicePlan) (networkServiceUnit, error) {
	result, err := n.runner.Run(ctx, runner.Command{Name: "/usr/bin/systemctl", Args: []string{"show", "--no-pager", "--property=LoadState,ActiveState,MainPID,InvocationID,ControlGroup,FragmentPath,DropInPaths,Job", "--", plan.UnitName}, Env: map[string]string{"LC_ALL": "C"}})
	return parseNetworkServiceUnit(result.Stdout, err, plan.UnitName)
}
func (n nativeNetworkServiceHost) systemctl(ctx context.Context, args ...string) error {
	_, err := n.runner.Run(ctx, runner.Command{Name: "/usr/bin/systemctl", Args: args, Env: map[string]string{"LC_ALL": "C"}})
	return err
}
func openNetworkServiceDirectory(directory, id string, create bool) (*os.Root, error) {
	if !importIDPattern.MatchString(id) {
		return nil, ErrNetworkConflict
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	for _, name := range []string{"network", "network/" + id} {
		if create {
			if err := root.Mkdir(name, 0700); err != nil && !errors.Is(err, os.ErrExist) {
				return nil, err
			}
		}
		info, err := root.Lstat(name)
		if err != nil {
			return nil, err
		}
		file, err := root.OpenFile(name, os.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
		if err != nil {
			return nil, err
		}
		var identity unix.Stat_t
		err = unix.Fstat(int(file.Fd()), &identity)
		_ = file.Close()
		if err != nil {
			return nil, err
		}
		if !info.IsDir() || int64(identity.Uid) != int64(os.Geteuid()) || identity.Mode&07777 != 0700 {
			return nil, errors.New("network service directory ownership differs")
		}
	}
	if create {
		parent, err := root.Open(".")
		if err != nil {
			return nil, err
		}
		err = parent.Sync()
		_ = parent.Close()
		if err != nil {
			return nil, err
		}
		anchor, err := root.Open("network")
		if err != nil {
			return nil, err
		}
		err = anchor.Sync()
		_ = anchor.Close()
		if err != nil {
			return nil, err
		}
	}
	return root.OpenRoot("network/" + id)
}

// This is a derived cache in a private, ID-bound directory. Replacement is
// allowed after validating its inode, unlike authority-bearing source data.
func writeNetworkServiceConfig(ctx context.Context, root *os.Root, data []byte) error {
	const name = "dnsmasq.conf"
	check := func(path string) (bool, error) {
		file, err := root.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		defer func() { _ = file.Close() }()
		var stat unix.Stat_t
		if err := unix.Fstat(int(file.Fd()), &stat); err != nil {
			return false, err
		}
		if stat.Mode&unix.S_IFMT != unix.S_IFREG || int64(stat.Uid) != int64(os.Geteuid()) || stat.Nlink != 1 || (stat.Mode&07777 != 0400 && stat.Mode&07777 != 0600) {
			return false, errors.New("network service config ownership differs")
		}
		observed, err := io.ReadAll(io.LimitReader(file, 1<<20))
		if err != nil {
			return false, err
		}
		return bytes.Equal(observed, data) && stat.Mode&07777 == 0400, nil
	}
	same, err := check(name)
	if err != nil || same {
		return err
	}
	if _, err := check(".dnsmasq.prepare"); err != nil {
		return err
	}
	if err := root.Remove(".dnsmasq.prepare"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	file, err := root.OpenFile(".dnsmasq.prepare", os.O_CREATE|os.O_EXCL|os.O_WRONLY|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, err := file.Write(data); err != nil {
		return err
	}
	if err := file.Chmod(0400); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := root.Rename(".dnsmasq.prepare", name); err != nil {
		return err
	}
	directory, err := root.Open(".")
	if err != nil {
		return err
	}
	defer func() { _ = directory.Close() }()
	return directory.Sync()
}

func (n nativeNetworkServiceHost) ready(ctx context.Context, plan NetworkServicePlan, state networkServiceUnit) (NetworkServiceObservation, error) {
	if !state.active || state.pending {
		return NetworkServiceObservation{}, nil
	}
	handle, err := unix.PidfdOpen(int(state.pid), 0)
	if err != nil {
		return NetworkServiceObservation{}, err
	}
	defer func() { _ = unix.Close(handle) }()
	executable, err := os.Stat(fmt.Sprintf("/proc/%d/exe", state.pid))
	if err != nil {
		return NetworkServiceObservation{}, err
	}
	expected, err := os.Stat("/usr/sbin/dnsmasq")
	if err != nil {
		return NetworkServiceObservation{}, err
	}
	if !os.SameFile(executable, expected) {
		return NetworkServiceObservation{}, errors.New("network service executable differs")
	}
	group, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", state.pid))
	if err != nil {
		return NetworkServiceObservation{}, err
	}
	if string(group) != "0::/system.slice/"+plan.UnitName+"\n" {
		return NetworkServiceObservation{}, errors.New("network service process escaped its cgroup")
	}
	probe, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	if !networkServiceGeneration(probe, net.JoinHostPort(plan.Gateway, "53"), plan.Generation) {
		return NetworkServiceObservation{}, nil
	}

	next, err := n.unit(ctx, plan)
	if err != nil {
		return NetworkServiceObservation{}, err
	}
	if next.pending || !next.active || next.pid != state.pid || next.invocation != state.invocation {
		return NetworkServiceObservation{}, nil
	}
	if err := unix.PidfdSendSignal(handle, 0, nil, 0); err != nil {
		return NetworkServiceObservation{}, err
	}
	return NetworkServiceObservation{PID: state.pid, InvocationID: state.invocation, ConfigSHA256: plan.ConfigSHA256}, nil
}

func (n nativeNetworkServiceHost) Ensure(ctx context.Context, plan NetworkServicePlan) (NetworkServiceObservation, error) {
	if !importIDPattern.MatchString(plan.NetworkID) || plan.UnitName != "forge-net-"+plan.NetworkID+".service" || !artifactDigestPattern.MatchString(plan.ConfigSHA256) || digest([]byte(plan.Config)) != plan.ConfigSHA256 {
		return NetworkServiceObservation{}, ErrNetworkConflict
	}
	boot, err := currentHostBootID()
	if err != nil {
		return NetworkServiceObservation{}, err
	}
	if boot != plan.HostBootID {
		return NetworkServiceObservation{}, ErrNetworkConflict
	}
	if err := n.systemctl(ctx, "is-active", "--quiet", "systemd-resolved.service"); err != nil {
		return NetworkServiceObservation{}, errors.New("network DNS requires an active host systemd-resolved service") //nolint:gocritic // debt(cause): drops the systemd-resolved is-active error
	}
	upstream, err := (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", "127.0.0.53:53")
	if err != nil {
		return NetworkServiceObservation{}, errors.New("network DNS requires the host resolver's TCP stub at 127.0.0.53:53") //nolint:gocritic // debt(cause): drops the resolver TCP stub dial error
	}
	_ = upstream.Close()
	unit, err := n.unit(ctx, plan)
	if err != nil {
		return NetworkServiceObservation{}, err
	}
	units, err := os.OpenRoot(launchUnitDirectory)
	if err != nil {
		return NetworkServiceObservation{}, err
	}
	defer func() { _ = units.Close() }()
	data := []byte(plan.Unit)
	if unit.loaded {
		if err := verifyLaunchFile(ctx, units, plan.UnitName, bytesLaunchFile(data), 0, 0, 0600); err != nil {
			return NetworkServiceObservation{}, err
		}
	}
	if err := n.prepareConfig(ctx, plan); err != nil {
		return NetworkServiceObservation{}, err
	}
	if err := installLaunchFile(ctx, units, plan.UnitName, bytes.NewReader(data), bytesLaunchFile(data), 0, 0, 0600); err != nil {
		return NetworkServiceObservation{}, err
	}
	if err := n.systemctl(ctx, "daemon-reload"); err != nil {
		return NetworkServiceObservation{}, err
	}
	// A current generation survives manager restart without another activation.
	// Pending jobs are observed first, rather than queued again.
	for unit.pending {
		select {
		case <-ctx.Done():
			return NetworkServiceObservation{}, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
		unit, err = n.unit(ctx, plan)
		if err != nil {
			return NetworkServiceObservation{}, err
		}
	}
	if result, err := n.ready(ctx, plan, unit); err != nil || result.PID != 0 {
		return result, err
	}
	if err := n.activate(ctx, plan); err != nil {
		return NetworkServiceObservation{}, err
	}
	for {
		unit, err = n.unit(ctx, plan)
		if err != nil {
			return NetworkServiceObservation{}, err
		}
		if result, err := n.ready(ctx, plan, unit); err != nil || result.PID != 0 {
			return result, err
		}
		select {
		case <-ctx.Done():
			return NetworkServiceObservation{}, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// activate restarts the unit on a new config generation. systemd counts manual
// starts against the unit's StartLimitBurst (5 in 60 s), and every new lease is
// a new generation, so several machines starting together used to exhaust it:
// the sixth restart failed with start-limit-hit, systemctl exited 1, and DHCP
// and DNS stayed down for every start until the interval passed. A restart
// Forge asks for is a deliberate generation change, not a crash loop, so
// reset-failed first flushes the counter (systemd.unit(5)). The limit still
// bounds the unit's own Restart=on-failure loop between generations.
func (n nativeNetworkServiceHost) activate(ctx context.Context, plan NetworkServicePlan) error {
	// After a host reboot, a freshly written runtime unit is not yet loaded in
	// systemd, so reset-failed exits 1 ("Unit ... not loaded.") with no start
	// limit to clear. Flush when loaded; propagate any other reset failure.
	if result, err := n.runner.Run(ctx, runner.Command{
		Name: "/usr/bin/systemctl",
		Args: []string{"reset-failed", "--", plan.UnitName},
		Env:  map[string]string{"LC_ALL": "C"},
	}); err != nil && !strings.Contains(string(result.Stderr), "not loaded") {
		return fmt.Errorf("reset the network service start limit: %w", err)
	}
	if err := n.systemctl(ctx, "restart", "--", plan.UnitName); err != nil {
		return fmt.Errorf("restart the network service: %w", err)
	}
	return nil
}

// Use TCP to the checked bridge address, never the host's search domains or
// default resolver. Only one exact generation marker acknowledges readiness.
func networkServiceGeneration(ctx context.Context, endpoint, generation string) bool {
	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", endpoint)
	}}
	values, err := resolver.LookupTXT(ctx, "_forge-generation.forge.test.")
	return err == nil && len(values) == 1 && values[0] == generation
}

func (n nativeNetworkServiceHost) prepareConfig(ctx context.Context, plan NetworkServicePlan) error {
	// Validate from stdin before replacing the active cache. A rejected update
	// must leave the last valid file available to an independent daemon restart.
	if _, err := n.runner.Run(ctx, runner.Command{Name: "/usr/sbin/dnsmasq", Args: []string{"--test", "--conf-file=-"}, Stdin: strings.NewReader(plan.Config), Env: map[string]string{"LC_ALL": "C"}}); err != nil {
		return errors.New("network service config failed dnsmasq syntax validation") //nolint:gocritic // debt(cause): drops the dnsmasq --test error
	}
	root, err := openNetworkServiceDirectory(n.directory, plan.NetworkID, true)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	return writeNetworkServiceConfig(ctx, root, []byte(plan.Config))
}

func (n nativeNetworkServiceHost) Inspect(ctx context.Context, plan NetworkServicePlan) (NetworkServiceObservation, error) {
	boot, err := currentHostBootID()
	if err != nil {
		return NetworkServiceObservation{}, err
	}
	if boot != plan.HostBootID {
		return NetworkServiceObservation{}, ErrNetworkConflict
	}
	root, err := openNetworkServiceDirectory(n.directory, plan.NetworkID, false)
	if err != nil {
		return NetworkServiceObservation{}, err
	}
	defer func() { _ = root.Close() }()
	info, err := root.Lstat("dnsmasq.conf")
	if err != nil {
		return NetworkServiceObservation{}, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return NetworkServiceObservation{}, ErrNetworkConflict
	}
	if err := verifyLaunchFile(ctx, root, "dnsmasq.conf", bytesLaunchFile([]byte(plan.Config)), 0, stat.Gid, 0400); err != nil {
		return NetworkServiceObservation{}, err
	}
	units, err := os.OpenRoot(launchUnitDirectory)
	if err != nil {
		return NetworkServiceObservation{}, err
	}
	defer func() { _ = units.Close() }()
	if err := verifyLaunchFile(ctx, units, plan.UnitName, bytesLaunchFile([]byte(plan.Unit)), 0, 0, 0600); err != nil {
		return NetworkServiceObservation{}, err
	}
	unit, err := n.unit(ctx, plan)
	if err != nil {
		return NetworkServiceObservation{}, err
	}
	return n.ready(ctx, plan, unit)
}
