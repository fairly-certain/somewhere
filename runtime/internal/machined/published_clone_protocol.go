package machined

import (
	"context"
	"errors"
	"net/http"
	"slices"
)

func (c *Client) CloneApplicationBase(ctx context.Context, q PublicationCloneRequest) (GenerationClone, error) {
	var item GenerationClone
	if err := validatePublicationCloneRequest(q); err != nil {
		return item, err
	}
	ctx, cancel := context.WithTimeout(ctx, diskPrepareTimeout+4*launchTimeout)
	defer cancel()
	s, err := c.Status(ctx)
	if err != nil {
		return item, err
	}
	if !slices.Contains(s.Capabilities, publishedCloneCapability) {
		return item, errors.New("install a runtime supporting published application clones")
	}
	if err := c.requireStorageDeviceIdentities(ctx); err != nil {
		return item, err
	}
	longHTTP := *c.http
	longHTTP.Timeout = 0
	client := Client{http: &longHTTP, trace: c.trace}
	if err := client.request(ctx, http.MethodPost, "/v1/application-bases/"+q.PublicationID+"/clones", q, &item); err != nil {
		return item, err
	}
	if validateGenerationClone(item) != nil || item.PublicationID != q.PublicationID || item.Request != q.cloneRequest(item.Source.ID) || item.Stage != "ready" {
		return GenerationClone{}, ErrGenerationClone
	}
	return item, nil
}
