package machined

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"
)

const launchReviewCapability = "launch-review"
const storageLayoutReviewCapability = "storage-layout-review"

func (c *Client) ReviewLaunch(ctx context.Context, id string, network bool) (LaunchReview, error) {
	if !importIDPattern.MatchString(id) {
		return LaunchReview{}, ErrMachineNotFound
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	status, err := c.Status(ctx)
	if err != nil {
		return LaunchReview{}, err
	}
	if !slices.Contains(status.Capabilities, launchReviewCapability) {
		return LaunchReview{}, fmt.Errorf("installed runtime does not support launch review; install a compatible management service")
	}
	if network && !slices.Contains(status.Capabilities, networkedCanaryCapability) {
		return LaunchReview{}, errors.New("installed runtime does not support networked launch review")
	}
	longHTTP := *c.http
	longHTTP.Timeout = 0
	client := Client{http: &longHTTP, trace: c.trace}
	var review LaunchReview
	endpoint := "/v1/machines/" + id + "/launch-review"
	if network {
		endpoint += "?network=true"
	}
	err = client.request(ctx, http.MethodGet, endpoint, nil, &review)
	if err == nil && (!review.PoolName.valid() || review.MachineID != id || review.Identity.MachineID != id || review.Root.MachineID != id || !importIDPattern.MatchString(review.ReviewID) || len(review.Outstanding) == 0 || (review.Network != nil) != network) {
		return LaunchReview{}, errors.New("runtime returned an inconsistent launch review")
	}
	if err == nil && review.StorageLayout != nil {
		mapping, mappingErr := mapLaunchStorage(review.PoolName, review.Root, review.StorageLayout)
		actual, actualErr := json.Marshal(review.BootConfig["drives"])
		expected, expectedErr := json.Marshal(mapping.drives)
		if !slices.Contains(status.Capabilities, storageLayoutReviewCapability) || mappingErr != nil || actualErr != nil || expectedErr != nil || !bytes.Equal(actual, expected) {
			return LaunchReview{}, errors.New("runtime returned an inconsistent storage layout review")
		}
	}
	return review, err
}
