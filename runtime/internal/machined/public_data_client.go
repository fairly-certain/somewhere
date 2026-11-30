package machined

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"

	"github.com/fairly-certain/somewhere/runtime/internal/basework"
)

func (c *Client) requirePublicData(ctx context.Context) error {
	status, err := c.Status(ctx)
	if err != nil {
		return err
	}
	if !slices.Contains(status.Capabilities, publicDataCapability) {
		return errors.New("install a compatible runtime with dedicated public base data support")
	}
	return nil
}

func (c *Client) PublicData(ctx context.Context) ([]PublicData, error) {
	if err := c.requirePublicData(ctx); err != nil {
		return nil, err
	}
	var items []PublicData
	if err := c.request(ctx, http.MethodGet, "/v1/public-base-data", nil, &items); err != nil {
		return nil, err
	}
	for _, item := range items {
		if validatePublicData(item) != nil {
			return nil, ErrPublicData
		}
	}
	return items, nil
}

func (c *Client) ReservePublicData(ctx context.Context, q PublicDataRequest) (PublicData, error) {
	var item PublicData
	if err := c.requirePublicData(ctx); err != nil {
		return item, err
	}
	ctx, cancel := context.WithTimeout(ctx, publicBuildTimeout)
	defer cancel()
	transport := *c.http
	transport.Timeout = 0
	client := Client{http: &transport, trace: c.trace}
	if err := client.request(ctx, http.MethodPost, "/v1/public-base-data", q, &item); err != nil {
		return item, err
	}
	if validatePublicData(item) != nil || item.RequestID != q.RequestID || item.BuildID != q.BuildID || item.Inputs.SHA256 != q.Inputs.SHA256 || !bytes.Equal(item.Inputs.Payload, q.Inputs.Payload) {
		return item, ErrPublicData
	}
	return item, nil
}

// RunPublicData resolves access lazily, only after the actual selected guest's
// application preflight. It sends one bounded frame and closes that input half.
// Callers must disable process dumps before passing a real credential loader.
func (c *Client) RunPublicData(ctx context.Context, id string, password func() (string, error), progress io.Writer) (PublicData, error) {
	var empty PublicData
	if !importIDPattern.MatchString(id) {
		return empty, ErrPublicData
	}
	ctx, cancel := context.WithTimeout(ctx, publicBuildTimeout)
	defer cancel()
	items, err := c.PublicData(ctx)
	if err != nil {
		return empty, err
	}
	var selected *PublicData
	for _, item := range items {
		if item.ID == id {
			candidate := item
			selected = &candidate
		}
	}
	if selected == nil {
		return empty, ErrPublicData
	}
	stream, err := c.openRuntimeStream(ctx, "/v1/public-base-data/"+id+"/run", publicDataStreamType)
	if err != nil {
		return empty, err
	}
	defer func() { _ = stream.Close() }()
	ready := false
	boot := ""
	for {
		message, err := basework.ReadDataMessage(stream)
		if err != nil {
			return empty, ErrPublicData
		}
		if message.DataID != id || message.InputsSHA256 != selected.Inputs.SHA256 {
			return empty, ErrPublicData
		}
		switch message.Kind {
		case "ready":
			if ready || selected.Stage == "ready" || password == nil {
				return empty, ErrPublicData
			}
			ready = true
			boot = message.GuestBootID
			value, err := password()
			if err != nil {
				return empty, errors.New("cannot resolve the selected temporary QA credential") //nolint:gocritic // debt(cause): drops the temporary QA credential lookup error
			}
			if basework.WriteDataCredential(stream, value) != nil || stream.CloseWrite() != nil {
				return empty, errors.New("temporary QA credential delivery failed")
			}
		case "phase":
			if !ready || message.GuestBootID != boot {
				return empty, ErrPublicData
			}
			if progress != nil {
				if _, err := io.WriteString(progress, "Base data: "+message.Phase+"\n"); err != nil {
					return empty, err
				}
			}
		case "complete":
			var done PublicData
			decoder := json.NewDecoder(bytes.NewReader(message.Payload))
			decoder.DisallowUnknownFields()
			if decoder.Decode(&done) != nil || !errors.Is(decoder.Decode(new(any)), io.EOF) || validatePublicData(done) != nil || done.Stage != "ready" || done.ID != selected.ID || done.BuildID != selected.BuildID || done.ActorUID != selected.ActorUID || done.RequestID != selected.RequestID || done.Review != selected.Review || !bytes.Equal(done.Inputs.Payload, selected.Inputs.Payload) || done.Result.GuestBootID != message.GuestBootID {
				return empty, ErrPublicData
			}
			return done, nil
		default:
			return empty, ErrPublicData
		}
	}
}
