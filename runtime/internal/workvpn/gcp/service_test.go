package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/testutil/wait"
)

// cloud models the external resource inventory, including attachment and deletion semantics.
type cloud struct {
	vm            *Instance
	disk          *Disk
	networks      []network
	subnets       []subnet
	rules         []firewallRule
	calls         []string
	creates       int
	disksCreated  int
	billing       bool
	failInventory bool
	failStop      bool
}

func (c *cloud) Replace(runner.Command) error { return errors.New("unexpected replace") }
func (c *cloud) Run(ctx context.Context, command runner.Command) (runner.Result, error) {
	if err := ctx.Err(); err != nil {
		return runner.Result{}, err
	}
	args := command.Args
	c.calls = append(c.calls, strings.Join(args, " "))
	reply := func(value any) (runner.Result, error) {
		data, err := json.Marshal(value)
		return runner.Result{Stdout: data}, err
	}
	has := func(arg string) bool { return slices.Contains(args, arg) }
	switch strings.Join(args[:3], " ") {
	case "projects describe forge-test-vpn":
		return reply(map[string]any{"lifecycleState": "ACTIVE", "labels": map[string]string{"managed-by": "forge", "forge-component": "work-vpn"}})
	case "billing projects describe":
		return reply(map[string]bool{"billingEnabled": c.billing})
	case "services enable compute.googleapis.com":
		return reply(nil)
	case "compute instances list":
		if c.failInventory {
			return runner.Result{Stderr: []byte("permission denied")}, errors.New("permission denied")
		}
		if c.vm == nil {
			return reply([]Instance{})
		}
		return reply([]Instance{*c.vm})
	case "compute disks list":
		if c.disk == nil {
			return reply([]Disk{})
		}
		return reply([]Disk{*c.disk})
	case "compute networks list":
		return reply(c.networks)
	case "compute networks create":
		c.networks = []network{{Name: "forge-work-vpn", ID: "11", Description: ownership}}
		return reply(c.networks)
	case "compute networks subnets":
		switch args[3] {
		case "list":
			return reply(c.subnets)
		case "create":
			c.subnets = []subnet{{Name: "forge-work-vpn", ID: "12", Description: ownership, Network: "forge-work-vpn", Region: "europe-west2", CIDR: "172.31.254.0/28"}}
			return reply(c.subnets)
		}
	case "compute firewall-rules list":
		return reply(c.rules)
	case "compute firewall-rules create":
		if args[3] == "forge-work-vpn-bootstrap-iap" {
			var rule firewallRule
			_ = json.Unmarshal([]byte(`{"name":"forge-work-vpn-bootstrap-iap","description":"forge-work-vpn-v1","network":"forge-work-vpn","direction":"INGRESS","priority":900,"sourceRanges":["35.235.240.0/20"],"targetTags":["forge-work-vpn"],"allowed":[{"IPProtocol":"tcp","ports":["22"]}]}`), &rule)
			c.rules = append(c.rules, rule)
			return reply(rule)
		}

		var rule firewallRule
		_ = json.Unmarshal([]byte(`{"name":"forge-work-vpn-deny-ingress","description":"forge-work-vpn-v1","network":"forge-work-vpn","direction":"INGRESS","priority":1000,"sourceRanges":["0.0.0.0/0"],"targetTags":["forge-work-vpn"],"denied":[{"IPProtocol":"all"}]}`), &rule)
		c.rules = append(c.rules, rule)
		return reply(rule)
	case "compute firewall-rules delete":
		c.rules = slices.DeleteFunc(c.rules, func(rule firewallRule) bool { return rule.Name == args[3] })
		return reply(nil)

	case "compute disks create":
		c.disksCreated++
		c.disk = &Disk{Name: "forge-work-vpn-boot", ID: "101", Zone: "europe-west2-a", Type: "pd-standard", SizeGB: "10", Labels: map[string]string{"managed-by": "forge", "forge-component": "work-vpn", "forge-gateway": "primary"}}
		return reply(c.disk)
	case "compute instances create":
		if c.disk == nil || len(c.disk.Users) > 0 || c.vm != nil {
			return runner.Result{}, errors.New("resource exists or disk already attached")
		}
		if !has("--disk=name=forge-work-vpn-boot,boot=yes,auto-delete=no,mode=rw,device-name=forge-work-vpn-boot") || !has("--can-ip-forward") || !has("--no-service-account") || !has("--network-tier=STANDARD") {
			return runner.Result{}, errors.New("unsafe creation settings")
		}
		c.creates++
		c.vm = &Instance{Name: "forge-work-vpn", ID: string(rune('1' + c.creates)), Zone: "europe-west2-a", Status: "RUNNING", MachineType: "e2-micro", CanIPForward: true, Labels: c.disk.Labels, Disks: []attachedDisk{{Source: c.disk.Name, Boot: true, Mode: "READ_WRITE"}}, Interfaces: []networkInterface{{Network: "forge-work-vpn", Subnetwork: "forge-work-vpn", AccessConfigs: []accessConfig{{NATIP: "203.0.113.2", NetworkTier: "STANDARD"}}}}}
		c.vm.Tags.Items = []string{"forge-work-vpn"}
		c.disk.Users = []string{"projects/forge-test-vpn/zones/europe-west2-a/instances/forge-work-vpn"}
		return reply(c.vm)
	case "compute instances set-disk-auto-delete":
		c.vm.Disks[0].AutoDelete = false
		return reply(nil)
	case "compute instances stop":
		if c.failStop {
			return runner.Result{Stderr: []byte("stop failed")}, errors.New("stop failed")
		}
		c.vm.Status = "TERMINATED"
		return reply(nil)
	case "compute instances start":
		c.vm.Status = "RUNNING"
		return reply(c.vm)
	case "compute instances delete":
		if !has("--keep-disks=all") || c.vm.Status != "TERMINATED" || c.vm.Disks[0].AutoDelete {
			return runner.Result{}, errors.New("unsafe deletion")
		}
		c.vm = nil
		c.disk.Users = nil
		return reply(nil)
	}
	return runner.Result{}, errors.New("unexpected gcloud operation: " + strings.Join(args, " "))
}

func service(t *testing.T, c *cloud) *Service {
	t.Helper()
	return &Service{Runner: c, Config: DefaultConfig("forge-test-vpn"), RecordPath: filepath.Join(t.TempDir(), "gateway.json")}
}

func TestLifecyclePreservesDiskAcrossRepeatUpDownAndRecreation(t *testing.T) {
	c := &cloud{billing: true}
	s := service(t, c)
	ctx := context.Background()
	if _, err := s.Up(ctx); err != nil {
		t.Fatal(err)
	}
	diskID, vmID := c.disk.ID, c.vm.ID
	if _, err := s.Up(ctx); err != nil {
		t.Fatal(err)
	}
	c.vm.Status = "TERMINATED"
	if _, err := s.Up(ctx); err != nil {
		t.Fatal(err)
	}
	if c.creates != 1 || c.disksCreated != 1 || c.vm.ID != vmID {
		t.Fatal("repeated up or stopped VM created duplicates")
	}
	if _, err := s.Down(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Down(ctx); err != nil {
		t.Fatal(err)
	}
	if c.vm != nil || c.disk == nil || c.disk.ID != diskID {
		t.Fatal("down did not preserve the disk")
	}
	loaded, err := Load(s.RecordPath)
	if err != nil {
		t.Fatal(err)
	}
	s.Config = loaded
	if _, err := s.Up(ctx); err != nil {
		t.Fatal(err)
	}
	if c.creates != 2 || c.disksCreated != 1 || c.disk.ID != diskID || c.vm.ID == vmID {
		t.Fatal("recreation did not reuse the retained disk with a new VM")
	}
}

func TestUnsafeOrUnknownResourcesNeverTriggerCreationOrDeletion(t *testing.T) {
	for _, scenario := range []string{"inventory-denied", "disk-in-use", "wrong-owner", "disk-replaced", "missing-retained-disk", "stop-failed", "billing-closed", "unexpected-ingress"} {
		t.Run(scenario, func(t *testing.T) {
			c := &cloud{billing: true}
			s := service(t, c)
			ctx := context.Background()
			if _, err := s.Up(ctx); err != nil {
				t.Fatal(err)
			}
			beforeCreates, beforeDisks := c.creates, c.disksCreated
			down := false
			switch scenario {
			case "inventory-denied":
				c.failInventory = true
			case "disk-in-use":
				c.vm = nil
				c.disk.Users = []string{"instances/another-vm"}
			case "wrong-owner":
				c.vm.Labels = map[string]string{"managed-by": "someone-else"}
			case "disk-replaced":
				c.disk.ID = "202"
			case "missing-retained-disk":
				c.vm = nil
				c.disk = nil
			case "stop-failed":
				c.failStop = true
				down = true
			case "billing-closed":
				c.billing = false
			case "unexpected-ingress":
				c.rules = append(c.rules, firewallRule{Name: "allow-public", Network: "forge-work-vpn", Direction: "INGRESS", Allowed: []struct {
					Protocol string   `json:"IPProtocol"`
					Ports    []string `json:"ports"`
				}{{Protocol: "tcp"}}})
			}
			var err error
			if down {
				_, err = s.Down(ctx)
			} else {
				_, err = s.Up(ctx)
			}
			if err == nil {
				t.Fatal("unsafe operation unexpectedly succeeded")
			}
			if c.creates != beforeCreates || c.disksCreated != beforeDisks {
				t.Fatal("unsafe resources caused new resource creation")
			}
			if down && c.vm == nil {
				t.Fatal("failed shutdown still deleted the VM")
			}
		})
	}
}

// TestResourceRecordAndLock runs in a synctest bubble: Lock's retry timer and
// the waits below move a fake clock, not a real one.
func TestResourceRecordAndLock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := &cloud{}
		s := service(t, c)
		if err := Save(s.RecordPath, s.Config); err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		unlock, err := Lock(ctx, s.RecordPath, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		if other, err := Lock(ctx, s.RecordPath, 300*time.Millisecond); err == nil {
			other()
			t.Fatal("second lifecycle operation acquired the same lock")
		}
		// A command started during a short one waits for it instead of failing.
		go func() {
			wait.Advance(300 * time.Millisecond)
			unlock()
		}()
		started := time.Now()
		waited, err := Lock(ctx, s.RecordPath, 5*time.Second)
		if err != nil || time.Since(started) < 250*time.Millisecond {
			t.Fatalf("waiting lock = %v after %s", err, time.Since(started))
		}
		defer waited()
		changed := s.Config
		changed.MachineType = "e2-medium"
		if err := Save(s.RecordPath, changed); err == nil {
			t.Fatal("unreviewed settings replaced the creation record")
		}
	})
}

func TestBootstrapResponseUsesFrameInsteadOfFirstLoginBanner(t *testing.T) {
	data := []byte("Creating home directory for administrator.\nSOMEWHERE_VPN_TAILSCALE_STATUS\n{\"BackendState\":\"NeedsLogin\"}\n")
	state, err := bootstrapState(data)
	if err != nil || state["BackendState"] != "NeedsLogin" {
		t.Fatal("first-login output obscured the framed response")
	}
	if _, err := bootstrapState([]byte("{\"BackendState\":\"Running\"}")); err == nil {
		t.Fatal("unframed output was trusted as an installation response")
	}
}

func TestBootstrapWindowClosesOnSuccessFailureAndCancellation(t *testing.T) {
	for _, outcome := range []string{"success", "failure", "cancelled"} {
		t.Run(outcome, func(t *testing.T) {
			c := &cloud{billing: true}
			s := service(t, c)
			if _, err := s.Up(context.Background()); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			err := s.withIAP(ctx, func() error {
				if len(c.rules) != 2 {
					t.Fatal("bootstrap access was not opened alongside the deny policy")
				}
				switch outcome {
				case "failure":
					return errors.New("installation failed")
				case "cancelled":
					cancel()
					return ctx.Err()
				}
				return nil
			})
			if (err == nil) != (outcome == "success") {
				t.Fatal("bootstrap outcome was lost")
			}
			if len(c.rules) != 1 || c.rules[0].Name != "forge-work-vpn-deny-ingress" {
				t.Fatal("bootstrap did not close its access or changed the deny policy")
			}
		})
	}
}

func TestGcloudFailureIsOneActionableLine(t *testing.T) {
	expired := "ERROR: (gcloud.compute.instances.list) There was a problem refreshing your current auth tokens: Reauthentication failed. cannot prompt during non-interactive execution.\nPlease run:\n\n  $ gcloud auth login\n\nto obtain new credentials.\n"
	if err := gcloudFailure("compute instances list", expired); !errors.Is(err, ErrLoginRequired) {
		t.Fatalf("expired login = %v", err)
	}
	other := "WARNING: something\nERROR: (gcloud.compute.instances.list) Some requests did not succeed:\n - Quota exceeded\n"
	if got := gcloudFailure("compute instances list", other).Error(); got != "gcloud compute instances list failed: ERROR: (gcloud.compute.instances.list) Some requests did not succeed:" {
		t.Fatalf("other = %q", got)
	}
}
