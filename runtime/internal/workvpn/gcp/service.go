package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn"
)

// Service reconciles only the named, labelled gateway resources.
type Service struct {
	Runner     runner.Runner
	Config     Config
	RecordPath string
}

// Disk describes the retained root and its attachment owners.
type Disk struct {
	Name   string            `json:"name"`
	ID     string            `json:"id"`
	Zone   string            `json:"zone"`
	Type   string            `json:"type"`
	SizeGB string            `json:"sizeGb"`
	Labels map[string]string `json:"labels"`
	Users  []string          `json:"users"`
}

type attachedDisk struct {
	Source     string `json:"source"`
	Boot       bool   `json:"boot"`
	AutoDelete bool   `json:"autoDelete"`
	Mode       string `json:"mode"`
}

type accessConfig struct {
	NATIP       string `json:"natIP"`
	NetworkTier string `json:"networkTier"`
}

type networkInterface struct {
	Network       string         `json:"network"`
	Subnetwork    string         `json:"subnetwork"`
	NetworkIP     string         `json:"networkIP"`
	AccessConfigs []accessConfig `json:"accessConfigs"`
}

// Instance contains only non-secret fields needed to verify ownership and topology.
type Instance struct {
	Name         string             `json:"name"`
	ID           string             `json:"id"`
	Zone         string             `json:"zone"`
	Status       string             `json:"status"`
	MachineType  string             `json:"machineType"`
	CanIPForward bool               `json:"canIpForward"`
	Labels       map[string]string  `json:"labels"`
	Disks        []attachedDisk     `json:"disks"`
	Interfaces   []networkInterface `json:"networkInterfaces"`
	Tags         struct {
		Items []string `json:"items"`
	} `json:"tags"`
	ServiceAccounts []json.RawMessage `json:"serviceAccounts"`
}

// Status reports infrastructure state independently of VPN authentication or reachability.
type Status struct {
	Project  string    `json:"project"`
	Zone     string    `json:"zone"`
	State    string    `json:"state"`
	Instance *Instance `json:"instance,omitempty"`
	Disk     *Disk     `json:"disk,omitempty"`
	VPN      string    `json:"vpn"`
	// Health is the gateway's own check, present when the VM runs and Tailscale SSH works.
	Health *workvpn.Health `json:"health,omitempty"`
}

func (s *Service) run(ctx context.Context, args ...string) ([]byte, error) {
	args = append(args, "--account="+s.Config.Account, "--project="+s.Config.Project, "--quiet")
	if !slices.ContainsFunc(args, func(arg string) bool { return strings.HasPrefix(arg, "--format=") }) {
		args = append(args, "--format=json")
	}
	result, err := s.Runner.Run(ctx, runner.Command{Name: "gcloud", Args: args,
		Env: map[string]string{"CLOUDSDK_CORE_LOG_HTTP": "false", "CLOUDSDK_CORE_DISABLE_PROMPTS": "1"}})
	if err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("gcloud %s cancelled: %w", strings.Join(args[:min(len(args), 3)], " "), ctx.Err())
		}
		return nil, gcloudFailure(strings.Join(args[:min(len(args), 3)], " "), string(result.Stderr))
	}
	return result.Stdout, nil
}

// ErrLoginRequired means gcloud has no usable login. Only the person can fix it, in a
// browser that forge vpn login opens, so apps show this sentence and a login button
// rather than gcloud's instructions.
var ErrLoginRequired = clierror.New("SW_GCLOUD_LOGIN_REQUIRED", "the Google Cloud login has expired or is missing").
	WithHint("Forge starts, stops and reads the cloud gateway's machine with gcloud, which needs you to log in again. Your password stays on Google's login page.").
	WithSuggestions("sw vpn login")

var loginMarkers = []string{"Reauthentication failed", "refreshing your current auth tokens", "gcloud auth login", "do not currently have an active account"}

// gcloudFailure keeps a failure to one line: the login error, or gcloud's ERROR line.
func gcloudFailure(command, stderr string) error {
	if slices.ContainsFunc(loginMarkers, func(marker string) bool { return strings.Contains(stderr, marker) }) {
		return ErrLoginRequired
	}
	line := strings.TrimSpace(stderr)
	for candidate := range strings.Lines(stderr) {
		if candidate = strings.TrimSpace(candidate); strings.HasPrefix(candidate, "ERROR:") {
			line = candidate
			break
		}
	}
	if first, _, cut := strings.Cut(line, "\n"); cut {
		line = first
	}
	return fmt.Errorf("gcloud %s failed: %s", command, line)
}

func (s *Service) save() error { return Save(s.RecordPath, s.Config) }

func labels() string { return "managed-by=forge,forge-component=work-vpn,forge-gateway=primary" }
func owned(l map[string]string) bool {
	return l["managed-by"] == "forge" && l["forge-component"] == "work-vpn" && l["forge-gateway"] == "primary"
}
func base(path string) string   { i := strings.LastIndex(path, "/"); return path[i+1:] }
func region(zone string) string { i := strings.LastIndex(zone, "-"); return zone[:i] }

// Status never creates resources or interprets API errors as an absent VM.
func (s *Service) Status(ctx context.Context) (Status, error) {
	st := Status{Project: s.Config.Project, Zone: s.Config.Zone, State: "absent", VPN: "not-checked"}
	if err := s.Config.Validate(); err != nil {
		return st, err
	}
	data, err := s.run(ctx, "compute", "instances", "list", "--format=json(name,id,zone,status,machineType,canIpForward,labels,disks,networkInterfaces,tags,serviceAccounts)")
	if err != nil {
		return st, err
	}
	var instances []Instance
	if err := json.Unmarshal(data, &instances); err != nil {
		return st, err
	}
	for _, vm := range instances {
		if vm.Name != s.Config.Instance && !owned(vm.Labels) {
			continue
		}
		if st.Instance != nil || vm.Name != s.Config.Instance || base(vm.Zone) != s.Config.Zone || !owned(vm.Labels) {
			return st, errors.New("conflicting gateway VM name, labels or zone; refusing to adopt or create another VM")
		}
		st.Instance = &vm
		st.State = vm.Status
	}
	data, err = s.run(ctx, "compute", "disks", "list", "--format=json(name,id,zone,type,sizeGb,labels,users)")
	if err != nil {
		return st, err
	}
	var disks []Disk
	if err := json.Unmarshal(data, &disks); err != nil {
		return st, err
	}
	for _, disk := range disks {
		if disk.Name != s.Config.Disk && !owned(disk.Labels) {
			continue
		}
		if st.Disk != nil || disk.Name != s.Config.Disk || base(disk.Zone) != s.Config.Zone || !owned(disk.Labels) {
			return st, errors.New("conflicting gateway disk name, labels or zone; refusing to adopt another disk")
		}
		if base(disk.Type) != s.Config.DiskType || disk.SizeGB != "10" {
			return st, errors.New("gateway boot disk must be 10 GB pd-standard")
		}
		if s.Config.DiskID != "" && disk.ID != s.Config.DiskID {
			return st, errors.New("gateway disk identity changed; retained configuration requires review")
		}
		st.Disk = &disk
	}
	if st.Instance != nil {
		if err := s.validateInstance(st); err != nil {
			return st, err
		}
	} else if st.Disk != nil {
		st.State = "disk-retained"
		if len(st.Disk.Users) > 0 {
			return st, errors.New("retained gateway disk is already attached; refusing to force-attach it")
		}
	}
	return st, nil
}

func (s *Service) validateInstance(st Status) error {
	vm := st.Instance
	if st.Disk == nil || len(vm.Disks) != 1 || !vm.Disks[0].Boot || base(vm.Disks[0].Source) != s.Config.Disk || vm.Disks[0].Mode != "READ_WRITE" {
		return errors.New("gateway VM does not have exactly the expected retained boot disk")
	}
	if len(st.Disk.Users) != 1 || base(st.Disk.Users[0]) != s.Config.Instance {
		return errors.New("gateway boot disk attachment does not match its VM")
	}
	if base(vm.MachineType) != s.Config.MachineType || !vm.CanIPForward || len(vm.ServiceAccounts) != 0 || !slices.Contains(vm.Tags.Items, s.Config.Instance) {
		return errors.New("gateway VM creation settings differ: expected e2-micro, IP forwarding, gateway tag and no service account")
	}
	if len(vm.Interfaces) != 1 {
		return errors.New("gateway VM must have one network interface")
	}
	nic := vm.Interfaces[0]
	if base(nic.Network) != s.Config.Network || base(nic.Subnetwork) != s.Config.Subnet || len(nic.AccessConfigs) != 1 || nic.AccessConfigs[0].NetworkTier != s.Config.NetworkTier {
		return errors.New("gateway VM network settings differ from its creation record")
	}
	return nil
}

func (s *Service) preflight(ctx context.Context) error {
	data, err := s.run(ctx, "projects", "describe", s.Config.Project)
	if err != nil {
		return err
	}
	var p struct {
		State  string            `json:"lifecycleState"`
		Labels map[string]string `json:"labels"`
	}
	if err := json.Unmarshal(data, &p); err != nil {
		return err
	}
	if p.State != "ACTIVE" || p.Labels["managed-by"] != "forge" || p.Labels["forge-component"] != "work-vpn" {
		return errors.New("gateway requires an ACTIVE dedicated project labelled managed-by=forge,forge-component=work-vpn")
	}
	data, err = s.run(ctx, "billing", "projects", "describe", s.Config.Project)
	if err != nil {
		return err
	}
	var billing struct {
		Enabled bool `json:"billingEnabled"`
	}
	if err := json.Unmarshal(data, &billing); err != nil {
		return err
	}
	if !billing.Enabled {
		return errors.New("gateway project has no active billing; update the payment method, reopen its billing account and link the project")
	}
	return nil
}

// Up reuses a running VM, starts a stopped VM or attaches the retained disk to a new VM.
func (s *Service) Up(ctx context.Context) (Status, error) {
	if err := s.Config.Validate(); err != nil {
		return Status{}, err
	}
	if err := s.preflight(ctx); err != nil {
		return Status{}, err
	}
	// API enablement is explicit and confined to the dedicated project. Inventory comes next.
	if _, err := s.run(ctx, "services", "enable", "compute.googleapis.com", "iap.googleapis.com", "oslogin.googleapis.com"); err != nil {
		return Status{}, err
	}
	st, err := s.Status(ctx)
	if err != nil {
		return st, err
	}
	if err := s.ensureNetwork(ctx); err != nil {
		return st, err
	}
	if st.Instance != nil {
		if err := s.preserveBoot(ctx); err != nil {
			return st, err
		}
		switch st.State {
		case "RUNNING":
		case "TERMINATED", "SUSPENDED":
			action := "start"
			if st.State == "SUSPENDED" {
				action = "resume"
			}
			if _, err := s.run(ctx, "compute", "instances", action, s.Config.Instance, "--zone="+s.Config.Zone); err != nil {
				return st, err
			}
		default:
			return st, fmt.Errorf("gateway VM is %s; wait for its operation to finish and retry", st.State)
		}
	} else {
		if st.Disk == nil {
			if s.Config.DiskID != "" {
				return st, errors.New("recorded retained disk is missing; refusing to replace it with an empty disk")
			}
			_, createErr := s.run(ctx, "compute", "disks", "create", s.Config.Disk, "--zone="+s.Config.Zone, "--size=10GB", "--type="+s.Config.DiskType, "--image-project="+s.Config.ImageProject, "--image-family="+s.Config.ImageFamily, "--labels="+labels())
			st, err = s.Status(ctx)
			if err != nil {
				return st, err
			}
			if st.Disk == nil {
				return st, fmt.Errorf("create retained boot disk: %w", createErr)
			}
		}
		if len(st.Disk.Users) > 0 {
			return st, errors.New("gateway disk is in use; no force-attach will be attempted")
		}
		s.Config.DiskID = st.Disk.ID
		if err := s.save(); err != nil {
			return st, err
		}
		_, createErr := s.run(ctx, "compute", "instances", "create", s.Config.Instance, "--zone="+s.Config.Zone, "--machine-type="+s.Config.MachineType,
			"--disk=name="+s.Config.Disk+",boot=yes,auto-delete=no,mode=rw,device-name="+s.Config.Disk,
			"--network="+s.Config.Network, "--subnet="+s.Config.Subnet, "--network-tier="+s.Config.NetworkTier, "--stack-type=IPV4_ONLY",
			"--can-ip-forward", "--no-service-account", "--no-scopes", "--shielded-secure-boot", "--tags="+s.Config.Instance, "--labels="+labels(),
			"--metadata=block-project-ssh-keys=TRUE,enable-oslogin=TRUE,disable-legacy-endpoints=TRUE,serial-port-enable=FALSE")
		st, err = s.Status(ctx)
		if err != nil {
			return st, err
		}
		if st.Instance == nil {
			return st, fmt.Errorf("create gateway VM: %w", createErr)
		}
	}
	st, err = s.Status(ctx)
	if err != nil {
		return st, err
	}
	if st.Instance == nil || st.Instance.Disks[0].AutoDelete {
		return st, errors.New("gateway boot-disk preservation was not established")
	}
	s.Config.DiskID, s.Config.InstanceID = st.Disk.ID, st.Instance.ID
	return st, s.save()
}

func (s *Service) preserveBoot(ctx context.Context) error {
	_, err := s.run(ctx, "compute", "instances", "set-disk-auto-delete", s.Config.Instance, "--disk="+s.Config.Disk, "--no-auto-delete", "--zone="+s.Config.Zone)
	return err
}

// Down requests guest shutdown before deleting only the VM. Project, disk and network remain.
func (s *Service) Down(ctx context.Context) (Status, error) {
	st, err := s.Status(ctx)
	if err != nil || st.Instance == nil {
		return st, err
	}
	if err := s.preserveBoot(ctx); err != nil {
		return st, err
	}
	st, err = s.Status(ctx)
	if err != nil {
		return st, err
	}
	if st.Instance == nil {
		return st, nil
	}
	if st.Instance.Disks[0].AutoDelete {
		return st, errors.New("refusing shutdown: boot disk still has auto-delete enabled")
	}
	switch st.State {
	case "RUNNING":
		if _, err := s.run(ctx, "compute", "instances", "stop", s.Config.Instance, "--zone="+s.Config.Zone); err != nil {
			return st, err
		}
	case "TERMINATED":
	default:
		return st, fmt.Errorf("gateway VM is %s; wait before deleting it", st.State)
	}
	st, err = s.Status(ctx)
	if err != nil {
		return st, err
	}
	if st.Instance != nil {
		if st.State != "TERMINATED" || st.Instance.Disks[0].AutoDelete {
			return st, errors.New("refusing deletion until clean stop and retained disk are confirmed")
		}
		if _, err := s.run(ctx, "compute", "instances", "delete", s.Config.Instance, "--zone="+s.Config.Zone, "--keep-disks=all"); err != nil {
			return st, err
		}
	}
	st, err = s.Status(ctx)
	if err != nil {
		return st, err
	}
	if st.Instance != nil || st.Disk == nil || len(st.Disk.Users) != 0 {
		return st, errors.New("VM deletion or boot disk retention could not be verified")
	}
	s.Config.InstanceID = ""
	s.Config.DiskID = st.Disk.ID
	return st, s.save()
}
