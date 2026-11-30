package machined

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
)

const diskCapability = "root-disks"

type DiskInventory struct {
	Templates []ImageTemplate `json:"templates" yaml:"templates"`
	Roots     []RootDisk      `json:"roots" yaml:"roots"`
}

func (c *Client) DiskInventory(ctx context.Context) (DiskInventory, error) {
	var result DiskInventory
	err := c.request(ctx, http.MethodGet, "/v1/disks", nil, &result)
	return result, err
}
func (c *Client) PrepareRootDisk(ctx context.Context, id string) (RootDisk, error) {
	if !importIDPattern.MatchString(id) {
		return RootDisk{}, ErrMachineNotFound
	}
	ctx, cancel := context.WithTimeout(ctx, diskPrepareTimeout)
	defer cancel()
	status, err := c.Status(ctx)
	if err != nil {
		return RootDisk{}, err
	}
	if !slices.Contains(status.Capabilities, diskCapability) {
		return RootDisk{}, fmt.Errorf("installed runtime does not support root disks; install a compatible management service")
	}
	streamHTTP := *c.http
	streamHTTP.Timeout = 0
	stream := Client{http: &streamHTTP, trace: c.trace}
	var disk RootDisk
	err = stream.request(ctx, http.MethodPost, "/v1/machines/"+id+"/root-disk", nil, &disk)
	if err == nil && (disk.MachineID != id || disk.Stage != "ready" || !importIDPattern.MatchString(disk.ID) || !validDiskGUID(disk.GUID)) {
		return RootDisk{}, errors.New("runtime returned an inconsistent root disk receipt")
	}
	return disk, err
}
