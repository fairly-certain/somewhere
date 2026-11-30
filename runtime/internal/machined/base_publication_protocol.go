package machined

import (
	"context"
	"errors"
	"net/http"
	"slices"
)

func (c *Client) basePublicationOperation(ctx context.Context, method, path string, body, result any) error {
	ctx, cancel := context.WithTimeout(ctx, diskPrepareTimeout)
	defer cancel()
	s, err := c.Status(ctx)
	if err != nil {
		return err
	}
	if !slices.Contains(s.Capabilities, basePublicationCapability) {
		return errors.New("install a runtime supporting application base publication")
	}
	longHTTP := *c.http
	longHTTP.Timeout = 0
	client := Client{http: &longHTTP, trace: c.trace}
	return client.request(ctx, method, path, body, result)
}

func (c *Client) BasePublications(ctx context.Context) ([]BasePublication, error) {
	var items []BasePublication
	if err := c.basePublicationOperation(ctx, http.MethodGet, "/v1/application-bases", nil, &items); err != nil {
		return nil, err
	}
	for _, p := range items {
		if err := validateBasePublication(p); err != nil {
			return nil, err
		}
	}
	return items, nil
}

func (c *Client) ApplicationBase(ctx context.Context) (ApplicationBaseHead, error) {
	var head ApplicationBaseHead
	if err := c.basePublicationOperation(ctx, http.MethodGet, "/v1/application-base", nil, &head); err != nil {
		return head, err
	}
	if head.Publication != nil {
		return head, validateBasePublication(*head.Publication)
	}
	return head, nil
}

func (c *Client) PublishApplicationBase(ctx context.Context, q BasePublicationRequest) (BasePublication, error) {
	var p BasePublication
	if err := validateBasePublicationRequest(q); err != nil {
		return p, err
	}
	if err := c.basePublicationOperation(ctx, http.MethodPost, "/v1/application-bases", q, &p); err != nil {
		return p, err
	}
	if validateBasePublication(p) != nil || p.Request != q {
		return BasePublication{}, ErrBasePublication
	}
	return p, nil
}
