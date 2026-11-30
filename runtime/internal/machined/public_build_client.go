package machined

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"strconv"
	"syscall"

	"github.com/fairly-certain/somewhere/runtime/internal/basework"
)

func (c *Client) PublicBuilds(ctx context.Context) ([]PublicBuild, error) {
	var items []PublicBuild
	if err := c.publicBuildOperation(ctx, http.MethodGet, "/v1/public-base-builds", nil, &items); err != nil {
		return nil, err
	}
	for _, item := range items {
		if err := validatePublicBuild(item); err != nil {
			return nil, err
		}
	}
	return items, nil
}

func (c *Client) ReservePublicBuild(ctx context.Context, q PublicBuildRequest) (PublicBuild, error) {
	var w PublicBuild
	if !importIDPattern.MatchString(q.RequestID) || !importIDPattern.MatchString(q.MachineID) || !importIDPattern.MatchString(q.StorageLayoutID) || q.Inputs.Validate() != nil {
		return w, ErrPublicBuild
	}
	if err := c.requireReusableImage(ctx); err != nil {
		return w, err
	}
	if err := c.publicBuildOperation(ctx, http.MethodPost, "/v1/public-base-builds", q, &w); err != nil {
		return w, err
	}
	if validatePublicBuild(w) != nil || w.RequestID != q.RequestID || w.LayoutID != q.StorageLayoutID || w.Review.Target.MachineID != q.MachineID || w.Inputs.SHA256 != q.Inputs.SHA256 {
		return w, ErrPublicBuild
	}
	return w, nil
}

func (c *Client) PublicBuilderFacts(ctx context.Context, machine, layout string) (basework.Target, error) {
	var target basework.Target
	if !importIDPattern.MatchString(machine) || !importIDPattern.MatchString(layout) {
		return target, ErrPublicBuild
	}
	body := struct {
		StorageLayoutID string `json:"storage_layout_id"`
	}{layout}
	if err := c.publicBuildOperation(ctx, http.MethodPost, "/v1/reusable-builders/"+machine+"/facts", body, &target); err != nil {
		return target, err
	}
	if target.MachineID != machine || !importIDPattern.MatchString(target.RootID) || !validDiskGUID(target.RootGUID) || !importIDPattern.MatchString(target.GuestMachineID) || !preparationUserPattern.MatchString(target.GuestUser) || target.GuestUser == "root" {
		return target, ErrPublicBuild
	}
	return target, nil
}

func (c *Client) PublicBuildFiles(ctx context.Context, id string) ([]PublicBuildFile, error) {
	if !importIDPattern.MatchString(id) {
		return nil, ErrPublicBuild
	}
	var files []PublicBuildFile
	if err := c.publicBuildOperation(ctx, http.MethodGet, "/v1/public-base-builds/"+id+"/files", nil, &files); err != nil {
		return nil, err
	}
	return files, nil
}

func (c *Client) PinPublicBuild(ctx context.Context, id string) (PublicBuildPin, error) {
	var pin PublicBuildPin
	if !importIDPattern.MatchString(id) {
		return pin, ErrPublicBuild
	}
	if err := c.publicBuildOperation(ctx, http.MethodPost, "/v1/public-base-builds/"+id+"/pin", struct{}{}, &pin); err != nil {
		return pin, err
	}
	if pin.BuildID != id || !importIDPattern.MatchString(pin.AttemptID) || !bootIDPattern.MatchString(pin.GuestBootID) || pin.CheckedAt.IsZero() {
		return pin, ErrPublicBuild
	}
	return pin, nil
}

func (c *Client) RunPublicBuild(ctx context.Context, id string) (PublicBuild, error) {
	var w PublicBuild
	if !importIDPattern.MatchString(id) {
		return w, ErrPublicBuild
	}
	if err := c.publicBuildOperation(ctx, http.MethodPost, "/v1/public-base-builds/"+id+"/run", struct{}{}, &w); err != nil {
		return w, err
	}
	if validatePublicBuild(w) != nil || w.ID != id || w.Stage != "ready" {
		return w, ErrPublicBuild
	}
	return w, nil
}

// TransferPublicBuildFile checks a local source against the retained review.
// Only bytes and the immutable position reach the manager, never the host path.
func (c *Client) TransferPublicBuildFile(ctx context.Context, w PublicBuild, position int, local string) (PublicBuildFile, error) {
	var ack PublicBuildFile
	if validatePublicBuild(w) != nil || position < 0 || position >= len(w.Review.Files) {
		return ack, ErrPublicBuild
	}
	spec := w.Review.Files[position]
	file, err := os.OpenFile(local, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return ack, err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() != spec.Bytes {
		return ack, errors.Join(ErrPublicBuild, err)
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, launchReader{ctx: ctx, reader: io.LimitReader(file, spec.Bytes+1)}); err != nil || hex.EncodeToString(hash.Sum(nil)) != spec.SHA256 {
		return ack, errors.Join(ErrPublicBuild, err)
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return ack, err
	}
	ctx, cancel := context.WithTimeout(ctx, publicBuildTimeout)
	defer cancel()
	if err := c.requirePublicBuild(ctx); err != nil {
		return ack, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://forge/v1/public-base-builds/"+w.ID+"/files/"+strconv.Itoa(position), file)
	if err != nil {
		return ack, err
	}
	request.Header.Set("Content-Type", "application/octet-stream")
	request.ContentLength = spec.Bytes
	transport := *c.http
	transport.Timeout = 0
	if err := c.do(request, &transport, &ack); err != nil {
		return ack, err
	}
	if ack.Position != position || ack.Name != spec.Name || ack.SHA256 != spec.SHA256 || ack.Bytes != spec.Bytes || !importIDPattern.MatchString(ack.AttemptID) || !bootIDPattern.MatchString(ack.GuestBootID) || ack.CheckedAt.IsZero() {
		return ack, ErrPublicBuild
	}
	return ack, nil
}
