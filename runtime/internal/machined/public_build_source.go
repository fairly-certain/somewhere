package machined

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"reflect"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/basework"
	"github.com/fairly-certain/somewhere/runtime/internal/guestcontrol"
)

// Caller owns the machine-state lease and storage admission. This checks live
// source ownership without changing a selection or starting a stopped guest.
func (r *Registry) reusableBuilderSource(ctx context.Context, machine, layout string, actor uint32) (BuilderStorage, error) {
	var empty BuilderStorage
	b, err := r.builderStorageForMachine(ctx, machine)
	if err != nil || b == nil || b.Stage != "ready" || b.ActorUID != actor || b.Request.Profile != ReusableBuilderProfile || b.Root == nil || b.Root.CloneSource != (VolumeCloneOrigin{}) || b.Root.GenerationID != "" || b.Layout == nil || b.Layout.ID != layout {
		return empty, errors.Join(ErrPublicBuild, err)
	}
	head, err := r.StorageHead(ctx, machine)
	if err != nil || !reflect.DeepEqual(head.Layout, b.Layout) {
		return empty, errors.Join(ErrPublicBuild, err)
	}
	current, err := r.Machine(ctx, machine)
	if err != nil || current != b.Machine {
		return empty, errors.Join(ErrPublicBuild, err)
	}
	root, err := r.rootDisk(ctx, machine)
	if err != nil || root == nil || *root != *b.Root {
		return empty, errors.Join(ErrPublicBuild, err)
	}
	store, err := r.storageRecord(ctx)
	if err != nil || store == nil || store.Stage != "ready" || store.ID != b.StoreID {
		return empty, errors.Join(ErrPublicBuild, err)
	}
	if err := r.inspectSelectedStorage(ctx, *store, b.storage(), b.Data); err != nil {
		return empty, err
	}
	return *b, nil
}

// Only a fixed owner calls this after checking its reusable source. The normal
// guest-control route never obtains this admission for a reusable profile.
func (r *Registry) openPublicBuildGuest(ctx context.Context, b BuilderStorage) (net.Conn, LaunchAttempt, error) {
	r.launchMu.Lock()
	if err := r.machineWorkBusyWithCancellation(ctx, b.Machine.ID, "", nil); err != nil {
		r.launchMu.Unlock()
		return nil, LaunchAttempt{}, err
	}
	if err := r.rootRestoreBusy(ctx, b.Machine.ID); err != nil {
		r.launchMu.Unlock()
		return nil, LaunchAttempt{}, err
	}
	attempts, err := r.Launches(ctx)
	if err != nil {
		r.launchMu.Unlock()
		return nil, LaunchAttempt{}, err
	}
	var selected *LaunchAttempt
	for _, a := range attempts {
		if a.MachineID != b.Machine.ID || launchTerminal(a.Stage) {
			continue
		}
		if selected != nil || a.Stage != "running" || a.Desired != "running" || a.Plan.Spec != b.Machine.Spec || a.Plan.Root != *b.Root || layoutDigest(a.Plan.StorageLayout) != layoutDigest(b.Layout) || !bootIDPattern.MatchString(a.Process.GuestBootID) {
			r.launchMu.Unlock()
			return nil, LaunchAttempt{}, ErrPublicBuild
		}
		candidate := a
		selected = &candidate
	}
	if selected == nil {
		r.launchMu.Unlock()
		return nil, LaunchAttempt{}, ErrGuestUnavailable
	}
	if r.guestStreams == nil {
		r.guestStreams = map[string]uint32{}
	}
	r.guestStreams[b.Machine.ID]++
	r.launchMu.Unlock()
	connection, err := r.launcher.OpenControl(ctx, *selected)
	if err != nil {
		r.releaseGuestControl(b.Machine.ID)
		return nil, *selected, err
	}
	return &admittedGuestConnection{Conn: connection, registry: r, machineID: b.Machine.ID}, *selected, nil
}

const publicBuilderFactsProgram = `import json,os,pwd
a=pwd.getpwuid(1000)
assert os.geteuid()==1000 and a.pw_dir=='/home/'+a.pw_name
print(json.dumps({'user':a.pw_name,'machine_id':open('/etc/machine-id').read().strip(),'kernel':open('/proc/sys/kernel/osrelease').read().strip()}))
`

func (r *Registry) readPublicBuilderFacts(ctx context.Context, b BuilderStorage) (basework.Target, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var target basework.Target
	network, err := r.NetworkInventory(ctx)
	if err != nil || network.Topology == nil || network.Topology.Stage != "topology-ready" || network.Resolver == nil || network.Resolver.Stage != "ready" || network.Resolver.Plan.NetworkID != network.Topology.ID {
		return target, errors.Join(ErrPublicBuild, err)
	}
	connection, attempt, err := r.openPublicBuildGuest(ctx, b)
	if err != nil {
		return target, err
	}
	var output preparationOutput
	result, err := guestcontrol.Execute(ctx, connection, guestcontrol.Request{Method: "exec", User: b.Machine.GuestUser, ExpectedBootID: attempt.Process.GuestBootID, Directory: "/", Argv: []string{"/usr/bin/python3", "-I", "-c", publicBuilderFactsProgram}, Environment: map[string]string{"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}}, guestcontrol.Streams{Output: &output})
	if err != nil || result.ExitCode != 0 || result.Ready.BootID != attempt.Process.GuestBootID {
		return target, errors.Join(ErrPublicBuild, err)
	}
	var facts struct {
		User      string `json:"user"`
		MachineID string `json:"machine_id"`
		Kernel    string `json:"kernel"`
	}
	if json.Unmarshal(output.Bytes(), &facts) != nil || facts.User != b.Machine.GuestUser || !importIDPattern.MatchString(facts.MachineID) || facts.MachineID == strings.Repeat("0", 32) || facts.Kernel != b.Machine.KernelRelease {
		return target, ErrPublicBuild
	}
	return basework.Target{MachineID: b.Machine.ID, RootID: b.Root.ID, RootGUID: b.Root.GUID, GuestUser: b.Machine.GuestUser, GuestMachineID: facts.MachineID, KernelRelease: facts.Kernel, Platform: "linux-" + b.Machine.Architecture, URLHost: b.Machine.Spec.Name + "." + network.Resolver.Plan.Domain, HostAlias: network.Topology.Gateway}, nil
}

// PublicBuilderFacts is an explicit guest action; passive getters never call it.
func (r *Registry) PublicBuilderFacts(ctx context.Context, machine, layout string, actor uint32) (basework.Target, error) {
	var target basework.Target
	if !importIDPattern.MatchString(machine) || !importIDPattern.MatchString(layout) {
		return target, ErrPublicBuild
	}
	finish, err := r.beginMachineState(ctx, machine)
	if err != nil {
		return target, err
	}
	defer finish()
	r.storageMu.Lock()
	b, err := r.reusableBuilderSource(ctx, machine, layout, actor)
	r.storageMu.Unlock()
	if err != nil {
		return target, err
	}
	return r.readPublicBuilderFacts(ctx, b)
}
