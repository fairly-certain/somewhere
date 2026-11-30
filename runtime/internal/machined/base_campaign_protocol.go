package machined

import (
	"context"
	"errors"
	"net/http"
	"slices"
)

func (c *Client) baseCampaignOperation(ctx context.Context, method string, body, result any) error {
	ctx, cancel := context.WithTimeout(ctx, diskPrepareTimeout)
	defer cancel()
	s, err := c.Status(ctx)
	if err != nil {
		return err
	}
	if !slices.Contains(s.Capabilities, baseCampaignCapability) {
		return errors.New("install a runtime supporting complete base campaigns")
	}
	longHTTP := *c.http
	longHTTP.Timeout = 0
	client := Client{http: &longHTTP, trace: c.trace}
	return client.request(ctx, method, "/v1/base-campaigns", body, result)
}

func (c *Client) BaseCampaignCertificates(ctx context.Context) ([]BaseCampaignCertificate, error) {
	var items []BaseCampaignCertificate
	if err := c.baseCampaignOperation(ctx, http.MethodGet, nil, &items); err != nil {
		return nil, err
	}
	for _, item := range items {
		if err := validateBaseCampaign(item); err != nil {
			return nil, err
		}
	}
	return items, nil
}

func (c *Client) CertifyBaseCampaign(ctx context.Context, q BaseCampaignRequest) (BaseCampaignCertificate, error) {
	var item BaseCampaignCertificate
	if !importIDPattern.MatchString(q.PlanID) || !importIDPattern.MatchString(q.StorageLayoutID) || !importIDPattern.MatchString(q.RequestID) {
		return item, ErrBaseVerification
	}
	if err := c.baseCampaignOperation(ctx, http.MethodPost, q, &item); err != nil {
		return item, err
	}
	if validateBaseCampaign(item) != nil || item.PlanID != q.PlanID || item.StorageLayoutID != q.StorageLayoutID || item.RequestID != q.RequestID {
		return item, ErrBaseVerification
	}
	return item, nil
}
