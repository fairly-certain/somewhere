package machined

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/runtime/internal/runtimeimage"
)

func TestLaunchReviewPreservesResourcesAndJailerProcessContract(t *testing.T) {
	t.Parallel()
	id, attempt := strings.Repeat("a", 32), strings.Repeat("b", 32)
	machine := Machine{ID: id, VSockCID: 3, Spec: MachineSpec{CPUs: 8, MemoryMiB: 12288, DiskGiB: 50}}
	identity := HostIdentity{MachineID: id, Name: "forge-vm-" + id[:16], UID: 901, GID: 1901, Stage: "ready"}
	root := RootDisk{ID: strings.Repeat("c", 32), MachineID: id, GUID: "124", Stage: "ready"}
	vmm := runtimeimage.Description{Kind: runtimeimage.VMMKind, ManifestSHA256: strings.Repeat("d", 64)}
	review, err := renderLaunchReview("/var/lib/sw-machined", "/usr/local/lib/somewhere/runtime/"+strings.Repeat("f", 64)+"/forge", "", machine, identity, root, runtimeimage.Description{}, vmm, attempt, nil)
	if err != nil {
		t.Fatal(err)
	}
	if review.Spec != machine.Spec || review.Root != root || review.Identity != identity || review.ReviewID != attempt || review.UnitName != "forge-vm-"+id+"-"+attempt+".service" || len(review.Outstanding) == 0 {
		t.Fatalf("inconsistent launch review: %+v", review)
	}
	properties := make(map[string]string)
	var devices []string
	for line := range strings.SplitSeq(review.Unit, "\n") {
		if key, value, ok := strings.Cut(line, "="); ok {
			properties[key] = value
			if key == "DeviceAllow" {
				devices = append(devices, value)
			}
		}
	}
	// The pinned jailer creates these character nodes before dropping root.
	// Creating userfaultfd is mandatory when the host exposes it, but this
	// boot path does not need permission to open it. The root zvol needs no mknod.
	if want := []string{"/dev/kvm rwm", "/dev/net/tun rwm", "/dev/userfaultfd m", "/dev/zvol/forge/machines/" + root.ID + " rw"}; !reflect.DeepEqual(devices, want) {
		t.Fatalf("jailer device policy = %v, want %v", devices, want)
	}
	for key, want := range map[string]string{"Type": "forking", "PIDFile": "/var/lib/sw-machined/j/firecracker/" + attempt + "/root/firecracker.pid", "GuessMainPID": "no", "Slice": "system.slice", "KillMode": "control-group", "Restart": "no", "CPUQuota": "800%", "MemoryMax": "12800M", "MemorySwapMax": "0", "OOMPolicy": "stop", "StandardOutput": "null", "StandardError": "null", "UMask": "0077"} {
		if properties[key] != want {
			t.Errorf("unit %s = %q, want %q", key, properties[key], want)
		}
	}
	for _, key := range []string{"BindsTo", "PartOf", "Requires", "WantedBy", "User", "Group"} {
		if properties[key] != "" {
			t.Errorf("unexpected manager dependency, automatic activation or premature identity drop: %s=%s", key, properties[key])
		}
	}
	want := "/usr/local/lib/somewhere/runtime/" + strings.Repeat("f", 64) + "/forge internal vmm-launch --state-dir /var/lib/sw-machined " + attempt
	if properties["ExecStart"] != want {
		t.Fatalf("jailer argv differ: %s", properties["ExecStart"])
	}
	wantExit := "/usr/local/lib/somewhere/runtime/" + strings.Repeat("f", 64) + "/forge internal vmm-exit --state-dir /var/lib/sw-machined " + attempt
	if properties["ExecStopPost"] != wantExit {
		t.Fatalf("exit capture is not pinned to the independent unit: %s", properties["ExecStopPost"])
	}
	data, err := json.Marshal(review.BootConfig)
	if err != nil {
		t.Fatal(err)
	}
	var boot struct {
		Machine struct {
			CPUs   uint32 `json:"vcpu_count"`
			Memory uint32 `json:"mem_size_mib"`
			SMT    bool   `json:"smt"`
		} `json:"machine-config"`
		Source struct {
			Kernel string `json:"kernel_image_path"`
			Args   string `json:"boot_args"`
		} `json:"boot-source"`
		Drives []struct {
			Path     string `json:"path_on_host"`
			Root     bool   `json:"is_root_device"`
			Readonly bool   `json:"is_read_only"`
			Cache    string `json:"cache_type"`
		} `json:"drives"`
		VSock struct {
			CID  uint32 `json:"guest_cid"`
			Path string `json:"uds_path"`
		} `json:"vsock"`
	}
	if err := json.Unmarshal(data, &boot); err != nil {
		t.Fatal(err)
	}
	if boot.Machine.CPUs != 8 || boot.Machine.Memory != 12288 || boot.Machine.SMT || boot.Source.Kernel != "/kernel" || !strings.Contains(boot.Source.Args, "root=/dev/vda rw init=/sbin/init") || (machine.Architecture == "amd64" && !strings.Contains(boot.Source.Args, "8250.nr_uarts=0 i8042.nopnp")) || len(boot.Drives) != 1 || boot.Drives[0].Path != "/root.disk" || !boot.Drives[0].Root || boot.Drives[0].Readonly || boot.Drives[0].Cache != "Writeback" || boot.VSock.CID != 3 || boot.VSock.Path != "/v.sock" {
		t.Fatalf("Firecracker 1.17 boot contract: %s", data)
	}
	for _, directory := range []string{"relative", "/var/lib/forge%H", "/var/lib/forge$USER", "/var/lib/forge space", "/var/lib/forge\nExecStart=/bin/true", "/var/lib/../forge", "/" + strings.Repeat("a", 100)} {
		if _, err := renderLaunchReview(directory, "/usr/local/lib/somewhere/runtime/"+strings.Repeat("f", 64)+"/forge", "", machine, identity, root, runtimeimage.Description{}, vmm, attempt, nil); err == nil {
			t.Errorf("accepted unsafe unit or socket path %q", directory)
		}
	}
	machinedSupervisor := "/usr/local/lib/somewhere/runtime/" + strings.Repeat("f", 64) + "/sw-machined"
	machinedReview, err := renderLaunchReview("/var/lib/sw-machined", machinedSupervisor, "somewhere", machine, identity, root, runtimeimage.Description{}, vmm, attempt, nil)
	if err != nil {
		t.Fatalf("renderLaunchReview rejected sw-machined supervisor: %v", err)
	}
	if !strings.Contains(machinedReview.Unit, "ExecStart="+machinedSupervisor+" internal vmm-launch") {
		t.Fatalf("unit missing sw-machined ExecStart: %s", machinedReview.Unit)
	}
	if !strings.Contains(machinedReview.Unit, "DeviceAllow=/dev/zvol/somewhere/machines/"+root.ID+" rw") || !matchesLaunchDevicePolicy(machinedReview) {
		t.Fatalf("unit does not grant access to the selected pool: %s", machinedReview.Unit)
	}
}

func TestLaunchReviewDoesNotPrepareMissingResources(t *testing.T) {
	t.Parallel()
	r, machine, host, _ := identityRegistry(t)
	defer func() { _ = r.Close() }()
	client := registryTestClient(t, r)
	if _, err := client.ReviewLaunch(t.Context(), machine.ID, false); err == nil {
		t.Fatal("review prepared a missing account")
	}
	if host.creates != 0 {
		t.Fatal("review created a system account")
	}
	if _, err := client.PrepareHostIdentity(t.Context(), machine.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := client.ReviewLaunch(t.Context(), machine.ID, false); err == nil {
		t.Fatal("review prepared missing storage")
	}
	for _, table := range []string{"storage_pool", "root_disks", "image_templates"} {
		var count int
		if err := r.db.QueryRowContext(t.Context(), "SELECT count(*) FROM "+table).Scan(&count); err != nil || count != 0 {
			t.Fatalf("review changed %s: %d %v", table, count, err)
		}
	}
	if _, err := os.Stat(filepath.Join(r.directory, "j")); !os.IsNotExist(err) {
		t.Fatalf("review created a jail: %v", err)
	}
}
