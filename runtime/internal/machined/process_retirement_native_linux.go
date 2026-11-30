package machined

import (
	"context"
	"errors"
	"os"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

// Unlike normal observation, retirement checks the current kernel even when an
// attempt belongs to an earlier host boot. It also accepts positively absent
// units after reboot, without trusting a missing unit file by itself.
func (n nativeLauncher) retirementUnit(ctx context.Context, attempt LaunchAttempt) (unitObservation, string, error) {
	var err error
	early := unpreparedColdAttempt(attempt)
	if early {
		for _, target := range []struct{ directory, name string }{{launchUnitDirectory, launchUnitName(attempt)}, {n.directory, "j/firecracker/" + attempt.ID}} {
			root, err := os.OpenRoot(target.directory)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return unitObservation{}, "", err
			}
			_, err = root.Lstat(target.name)
			_ = root.Close()
			if !errors.Is(err, os.ErrNotExist) {
				return unitObservation{}, "", errors.Join(ErrMachineDestruction, err)
			}
		}
		err = os.ErrNotExist
	} else {
		if err := n.validate(attempt); err != nil {
			return unitObservation{}, "", err
		}
		err = n.checkUnitFile(attempt)
	}
	missing := errors.Is(err, os.ErrNotExist)
	if err != nil && !missing {
		return unitObservation{}, "", err
	}
	query, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	result, commandErr := n.runner.Run(query, runner.Command{Name: "/usr/bin/systemctl", Args: []string{"show", "--no-pager", "--property=LoadState,ActiveState,SubState,MainPID,InvocationID,ControlGroup,MemoryCurrent,Job", "--", launchUnitName(attempt)}, Env: map[string]string{"LC_ALL": "C"}})
	// The parser permits a positively absent unit for planned attempts. Its
	// remaining identity checks apply unchanged to this retirement-only probe.
	probe := attempt
	probe.Stage = "planned"
	probe.Plan.UnitName = launchUnitName(attempt)
	unit, err := parseSystemdUnit(result.Stdout, commandErr, probe)
	if err != nil {
		return unitObservation{}, "", err
	}
	absent := strings.Contains("\n"+string(result.Stdout)+"\n", "\nLoadState=not-found\n")
	if absent && (!strings.Contains("\n"+string(result.Stdout)+"\n", "\nActiveState=inactive\n") || !strings.Contains("\n"+string(result.Stdout)+"\n", "\nSubState=dead\n")) {
		return unitObservation{}, "", errors.New("inconsistent absent unit state")
	}
	if missing && !absent {
		return unitObservation{}, "", errors.New("retirement found a loaded unit without its checked file")
	}
	if early && !absent {
		return unitObservation{}, "", ErrMachineDestruction
	}
	state := "inactive"
	if absent {
		state = "absent"
	}
	return unit, state, nil
}

func inactiveCgroupEvents(data []byte) error {
	found := false
	for line := range strings.SplitSeq(strings.TrimSpace(string(data)), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			return ErrMachineDestruction
		}
		if fields[0] == "populated" {
			if found || fields[1] != "0" {
				return ErrMachineDestruction
			}
			found = true
		}
	}
	if !found {
		return ErrMachineDestruction
	}
	return nil
}

func retirementCgroup(unit string) (string, error) {
	root, err := os.OpenRoot("/sys/fs/cgroup/system.slice")
	if errors.Is(err, os.ErrNotExist) {
		return "absent", nil
	}
	if err != nil {
		return "", err
	}
	defer func() { _ = root.Close() }()
	info, err := root.Lstat(unit)
	if errors.Is(err, os.ErrNotExist) {
		return "absent", nil
	}
	if err != nil {
		return "", err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return "", ErrMachineDestruction
	}
	data, err := root.ReadFile(unit + "/cgroup.events")
	if err != nil {
		return "", err
	}
	if err := inactiveCgroupEvents(data); err != nil {
		return "", err
	}
	return "empty", nil
}

// Retire stops only the retained unit and proves its complete cgroup empty.
// The collector stays within that cgroup. It does not unlink units or jail data.
func (n nativeLauncher) Retire(ctx context.Context, attempt LaunchAttempt, force bool) (ProcessRetirementProof, error) {
	boot, err := currentHostBootID()
	if err != nil {
		return ProcessRetirementProof{}, err
	}
	unit, _, err := n.retirementUnit(ctx, attempt)
	if err != nil {
		return ProcessRetirementProof{}, err
	}
	if unit.active {
		if boot != attempt.HostBootID {
			return ProcessRetirementProof{}, errors.New("earlier host boot has an unexpected live unit")
		}
		if err := n.Stop(ctx, attempt, force); err != nil {
			return ProcessRetirementProof{}, err
		}
	}
	for {
		unit, state, err := n.retirementUnit(ctx, attempt)
		if err != nil {
			return ProcessRetirementProof{}, err
		}
		if !unit.active {
			group, err := retirementCgroup(launchUnitName(attempt))
			if err != nil {
				return ProcessRetirementProof{}, err
			}
			return ProcessRetirementProof{AttemptID: attempt.ID, MachineID: attempt.MachineID, AttemptHostBootID: attempt.HostBootID, HostBootID: boot, UnitName: launchUnitName(attempt), UnitState: state, CgroupState: group, ObservedAt: time.Now().UTC()}, nil
		}
		timer := time.NewTimer(100 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ProcessRetirementProof{}, ctx.Err()
		case <-timer.C:
		}
	}
}
