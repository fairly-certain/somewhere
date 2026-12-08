package machined

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/runtimeimage"
)

var ErrLaunchReview = errors.New("launch inputs are unavailable or inconsistent")

var launchPathPattern = regexp.MustCompile(`^/[A-Za-z0-9/._-]+$`)

// LaunchReview is an ephemeral review, not a launch reservation or a boot
// receipt. It writes no jail, device, unit or configuration file. A future
// start must repeat these checks under its durable operation and admission lock.
type LaunchReview struct {
	PoolName      zfsPoolName              `json:"pool_name,omitempty" yaml:"pool_name,omitempty"`
	StorageLayout *StorageLayout           `json:"storage_layout,omitempty" yaml:"storage_layout,omitempty"`
	Network       *LaunchNetwork           `json:"network,omitempty" yaml:"network,omitempty"`
	MachineID     string                   `json:"machine_id" yaml:"machine_id"`
	ReviewID      string                   `json:"review_id" yaml:"review_id"`
	Identity      HostIdentity             `json:"identity" yaml:"identity"`
	Spec          MachineSpec              `json:"spec" yaml:"spec"`
	Root          RootDisk                 `json:"root" yaml:"root"`
	Kernel        runtimeimage.Description `json:"kernel" yaml:"kernel"`
	VMM           runtimeimage.Description `json:"vmm" yaml:"vmm"`
	JailRoot      string                   `json:"jail_root" yaml:"jail_root"`
	APISocket     string                   `json:"api_socket" yaml:"api_socket"`
	VSockSocket   string                   `json:"vsock_socket" yaml:"vsock_socket"`
	UnitName      string                   `json:"unit_name" yaml:"unit_name"`
	Unit          string                   `json:"unit" yaml:"unit"`
	BootConfig    map[string]any           `json:"boot_config" yaml:"boot_config"`
	Outstanding   []string                 `json:"outstanding" yaml:"outstanding"`
}

func (r *Registry) ReviewLaunch(ctx context.Context, id string, network bool) (LaunchReview, error) {
	// Match the future start's lock order. Disk preparation must not change a
	// selected root while it is being checked, even though this only reviews it.
	r.networkMu.Lock()
	defer r.networkMu.Unlock()
	r.identityMu.Lock()
	defer r.identityMu.Unlock()
	r.storageMu.Lock()
	defer r.storageMu.Unlock()
	plan, err := r.reviewLaunchLocked(ctx, id, "")
	if err != nil {
		return LaunchReview{}, err
	}
	if network {
		attachment, err := r.reviewLaunchNetwork(ctx, plan)
		if err != nil {
			return LaunchReview{}, fmt.Errorf("%w: %w", ErrLaunchReview, err)
		}
		bindLaunchNetwork(&plan, attachment)
	}
	return plan, nil
}

func (r *Registry) reviewLaunchLocked(ctx context.Context, id, reviewID string) (LaunchReview, error) {
	layout, err := r.launchStorageSelection(ctx, id)
	if err != nil {
		return LaunchReview{}, errors.Join(ErrLaunchReview, err)
	}
	return r.reviewLaunchInputs(ctx, id, reviewID, layout)
}

func (r *Registry) reviewLaunchInputs(ctx context.Context, id, reviewID string, layout *StorageLayout) (LaunchReview, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	machine, err := r.Machine(ctx, id)
	if err != nil {
		return LaunchReview{}, err
	}
	identity, err := r.hostIdentity(ctx, id)
	if err != nil {
		return LaunchReview{}, err
	}
	if identity == nil || identity.Stage != "ready" {
		return LaunchReview{}, fmt.Errorf("%w: prepare the host identity first", ErrLaunchReview)
	}
	uid, gid, exists, err := r.identities.Inspect(ctx, *identity)
	if err != nil || !exists || uid != identity.UID || gid != identity.GID {
		return LaunchReview{}, ErrHostIdentity
	}
	root, pool, err := r.reviewRoot(ctx, machine)
	if err != nil {
		return LaunchReview{}, fmt.Errorf("%w: %w", ErrLaunchReview, err)
	}
	if err := r.reviewSelectedStorage(ctx, root, layout); err != nil {
		return LaunchReview{}, errors.Join(ErrLaunchReview, err)
	}
	items, err := r.Artifacts(ctx)
	if err != nil {
		return LaunchReview{}, err
	}
	selected := make(map[runtimeimage.Kind]runtimeimage.Description)
	for _, input := range []struct {
		kind runtimeimage.Kind
		sha  string
	}{{runtimeimage.KernelKind, machine.Spec.KernelSHA256}, {runtimeimage.VMMKind, machine.Spec.VMMSHA256}} {
		for _, item := range items {
			if item.Description.Kind == input.kind && item.Description.ManifestSHA256 == input.sha {
				selected[input.kind] = item.Description
				break
			}
		}
		description, ok := selected[input.kind]
		if !ok || description.Architecture != machine.Architecture || description.Architecture != runtime.GOARCH {
			return LaunchReview{}, ErrLaunchReview
		}
	}
	kernel, vmm := selected[runtimeimage.KernelKind], selected[runtimeimage.VMMKind]
	if err := r.launcher.VerifyArtifacts(ctx, []runtimeimage.Description{kernel, vmm}); err != nil {
		return LaunchReview{}, fmt.Errorf("%w: %w", ErrLaunchReview, err)
	}
	if kernel.KernelRelease != machine.KernelRelease || vmm.RuntimeVersion != machine.RuntimeVersion {
		return LaunchReview{}, ErrLaunchReview
	}
	if reviewID == "" {
		reviewID, err = newResourceID()
		if err != nil {
			return LaunchReview{}, err
		}
	}
	supervisor, err := r.launcher.Supervisor(ctx)
	if err != nil {
		return LaunchReview{}, err
	}
	plan, err := renderLaunchReview(r.directory, supervisor, pool, machine, *identity, root, kernel, vmm, reviewID, layout)
	if err != nil {
		return plan, err
	}
	if err := r.bindBuilderStorageBootArguments(ctx, machine, &plan); err != nil {
		return LaunchReview{}, err
	}
	return plan, nil
}

func (r *Registry) reviewRoot(ctx context.Context, machine Machine) (RootDisk, zfsPoolName, error) {
	store, err := r.storageRecord(ctx)
	if err != nil {
		return RootDisk{}, "", err
	}
	root, err := r.rootDisk(ctx, machine.ID)
	if err != nil {
		return RootDisk{}, "", err
	}
	if store == nil || store.Stage != "ready" || root == nil || root.Stage != "ready" || root.StoreID != store.ID || root.CapacityBytes != int64(machine.Spec.DiskGiB)<<30 {
		return RootDisk{}, "", errors.New("prepare a ready root disk on the owned pool first")
	}
	_, err = r.inspectRootLineage(ctx, machine, *store, *root)
	return *root, store.PoolName, err
}

func renderLaunchReview(directory, supervisor string, pool zfsPoolName, machine Machine, identity HostIdentity, root RootDisk, kernel, vmm runtimeimage.Description, reviewID string, layout *StorageLayout) (LaunchReview, error) {
	// Avoid systemd's expansion and quoting languages entirely. The service
	// derives all paths, IDs and numeric arguments. Peers supply no command text.
	if !filepath.IsAbs(supervisor) || filepath.Clean(supervisor) != supervisor || !launchPathPattern.MatchString(supervisor) || !filepath.IsAbs(directory) || filepath.Clean(directory) != directory || !launchPathPattern.MatchString(directory) || !importIDPattern.MatchString(machine.ID) || !importIDPattern.MatchString(reviewID) || !validIdentityName(identity) || identity.MachineID != machine.ID || identity.UID == 0 || identity.GID == 0 {
		return LaunchReview{}, ErrLaunchReview
	}
	_, err := artifactObject(vmm)
	if err != nil {
		return LaunchReview{}, err
	}
	mapping, err := mapLaunchStorage(pool, root, layout)
	if err != nil {
		return LaunchReview{}, err
	}
	base := filepath.Join(directory, "j")
	jail := filepath.Join(base, "firecracker", reviewID, "root")
	api, vsock := filepath.Join(jail, "a.sock"), filepath.Join(jail, "v.sock")
	// Firecracker appends _<port> for guest-initiated streams. Reserve the full
	// uint32 suffix and the trailing NUL within Linux's 108-byte sun_path.
	if len(api) >= 108 || len(vsock)+len("_4294967295") >= 108 {
		return LaunchReview{}, fmt.Errorf("%w: runtime state path is too long for jailed Unix sockets", ErrLaunchReview)
	}
	unitName := "forge-vm-" + machine.ID + "-" + reviewID + ".service"
	args := []string{supervisor, "internal", "vmm-launch", "--state-dir", directory, reviewID}
	unit := fmt.Sprintf(`[Unit]
Description=Forge machine %s

[Service]
Type=forking
Slice=system.slice
PIDFile=%s/firecracker.pid
GuessMainPID=no
ExecStart=%s
ExecStopPost=%s
Restart=no
KillMode=control-group
TimeoutStartSec=30s
TimeoutStopSec=10s
UMask=0077
LimitNOFILE=2048
CPUAccounting=yes
MemoryAccounting=yes
CPUQuota=%d%%
MemoryMax=%dM
MemorySwapMax=0
OOMPolicy=stop
TasksMax=512
DevicePolicy=closed
DeviceAllow=/dev/kvm rwm
DeviceAllow=/dev/net/tun rwm
DeviceAllow=/dev/userfaultfd m
%s
StandardInput=null
StandardOutput=null
StandardError=null
`, machine.ID, jail, strings.Join(args, " "), exitCaptureCommand(directory, supervisor, reviewID), uint64(machine.Spec.CPUs)*100, uint64(machine.Spec.MemoryMiB)+vmmOverheadMiB, strings.Join(mapping.permissions, "\n"))
	// Fixed paths are relative to the jail. Networking is deliberately absent
	// until its owned lease and TAP are part of the durable start operation.
	bootArgs := "console=ttyS0 reboot=k panic=1 pci=off root=/dev/vda rw init=/sbin/init"
	if machine.Architecture == "amd64" {
		bootArgs = "console=ttyS0 reboot=k panic=1 pci=off 8250.nr_uarts=0 i8042.nopnp root=/dev/vda rw init=/sbin/init"
	}
	boot := map[string]any{
		"boot-source":    map[string]any{"kernel_image_path": "/kernel", "boot_args": bootArgs},
		"machine-config": map[string]any{"vcpu_count": machine.Spec.CPUs, "mem_size_mib": machine.Spec.MemoryMiB, "smt": false},
		"drives":         mapping.drives,
		"vsock":          map[string]any{"guest_cid": machine.VSockCID, "uds_path": "/v.sock"},
		"entropy":        map[string]any{},
	}
	if machine.Spec.GuestIdentity == 1 {
		source := boot["boot-source"].(map[string]any)
		source["boot_args"] = source["boot_args"].(string) + " sw.identity=1 sw.machine=" + machine.ID + " sw.root=" + root.ID + " sw.guid=" + root.GUID + " sw.name=" + machine.Spec.Name
	}
	plan := LaunchReview{PoolName: pool, StorageLayout: layout, MachineID: machine.ID, ReviewID: reviewID, Identity: identity, Spec: machine.Spec, Root: root, Kernel: kernel, VMM: vmm, JailRoot: jail, APISocket: api, VSockSocket: vsock, UnitName: unitName, Unit: unit, BootConfig: boot, Outstanding: []string{"native KVM, ZFS and jailed boot qualification", "owned network lease, TAP and firewall", "full application and source-conversion qualification", "suspension and host reboot recovery qualification", "native private boot capture qualification"}}
	if layout != nil {
		plan.Outstanding = append(plan.Outstanding, "native complete-storage lifecycle qualification")
	}
	return plan, nil
}
