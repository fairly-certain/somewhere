// Package gcp owns the retained-disk lifecycle of a Forge work VPN gateway.
package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"syscall"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
)

const ownership = "forge-work-vpn-v1"

// Config is a non-secret, durable description of the resources to recreate.
type Config struct {
	Schema             int    `json:"schema"`
	Account            string `json:"account"`
	Project            string `json:"project"`
	Zone               string `json:"zone"`
	MachineType        string `json:"machine_type"`
	Instance           string `json:"instance"`
	Disk               string `json:"disk"`
	DiskType           string `json:"disk_type"`
	DiskSizeGB         int    `json:"disk_size_gb"`
	ImageProject       string `json:"image_project"`
	ImageFamily        string `json:"image_family"`
	Network            string `json:"network"`
	Subnet             string `json:"subnet"`
	SubnetCIDR         string `json:"subnet_cidr"`
	NetworkTier        string `json:"network_tier"`
	CanIPForward       bool   `json:"can_ip_forward"`
	BootDiskAutoDelete bool   `json:"boot_disk_auto_delete"`
	ExternalIPv4       string `json:"external_ipv4"`
	PublicIngress      string `json:"public_ingress"`
	DiskID             string `json:"disk_id,omitempty"`
	InstanceID         string `json:"instance_id,omitempty"`
	NetworkID          string `json:"network_id,omitempty"`
	SubnetID           string `json:"subnet_id,omitempty"`
}

// DefaultConfig selects the supported reference deployment. It never selects a project implicitly.
func DefaultConfig(project string) Config {
	return Config{Schema: 1, Account: "vpn-admin@example.com", Project: project,
		Zone: "europe-west2-a", MachineType: "e2-micro", Instance: "forge-work-vpn",
		Disk: "forge-work-vpn-boot", DiskType: "pd-standard", DiskSizeGB: 10,
		ImageProject: "debian-cloud", ImageFamily: "debian-12", Network: "forge-work-vpn",
		Subnet: "forge-work-vpn", SubnetCIDR: "172.31.254.0/28", NetworkTier: "STANDARD", CanIPForward: true, ExternalIPv4: "EPHEMERAL", PublicIngress: "DENY"}
}

// Validate refuses incomplete or incompatible records rather than silently changing topology.
func (c Config) Validate() error {
	if c.Schema != 1 || !regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`).MatchString(c.Project) {
		return errors.New("VPN record requires schema 1 and an explicit valid Google Cloud project ID")
	}
	if c.Account == "" || !regexp.MustCompile(`^[^@\s]+@[^@\s]+\.[^@\s]+$`).MatchString(c.Account) {
		return errors.New("VPN record differs from the supported GCP creation settings; review it before continuing")
	}
	expected := DefaultConfig(c.Project)
	expected.Account = c.Account
	expected.DiskID, expected.InstanceID, expected.NetworkID, expected.SubnetID = c.DiskID, c.InstanceID, c.NetworkID, c.SubnetID
	if c != expected {
		return errors.New("VPN record differs from the supported GCP creation settings; review it before continuing")
	}
	return nil
}

// Load reads only the lifecycle record, never Google Cloud's active project setting.
func Load(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}
	var c Config
	if err := json.Unmarshal(data, &c); err != nil {
		return Config{}, fmt.Errorf("decode VPN record: %w", err)
	}
	return c, c.Validate()
}

// Save replaces the record atomically. The file contains resource settings and IDs only.
func Save(path string, c Config) error {
	if err := c.Validate(); err != nil {
		return err
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.Write(path, append(data, '\n'), 0o600, 0o700)
}

// Lock serialises local lifecycle operations, waiting up to wait for the current one;
// cloud names also prevent duplicate creation.
func Lock(ctx context.Context, path string, wait time.Duration) (func(), error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	// A status read holds the lock for a few seconds, so a command started meanwhile
	// waits for it instead of failing; up and down hold it for minutes.
	deadline := time.Now().Add(wait)
	for syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		if time.Now().After(deadline) {
			_ = file.Close()
			return nil, fmt.Errorf("another gateway lifecycle command has held this record's lock for %s; wait for it to finish", wait.Round(time.Second))
		}
		select {
		case <-ctx.Done():
			_ = file.Close()
			return nil, ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
	return func() { _ = file.Close() }, nil
}
