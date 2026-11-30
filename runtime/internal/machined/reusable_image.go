package machined

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"

	"github.com/fairly-certain/somewhere/runtime/internal/runtimeimage"
)

const reusableImageCapability = "reusable-image-admission"

func (c *Client) requireReusableImage(ctx context.Context) error {
	status, err := c.Status(ctx)
	if err != nil {
		return err
	}
	if !slices.Contains(status.Capabilities, reusableImageCapability) {
		return errors.New("install a runtime supporting reusable image admission")
	}
	return nil
}

// An omitted policy selects the original request's policy on replay. For new
// work the owner chooses the first image policy before committing the request.
func sameBuilderRequest(actual, requested BuilderStorageRequest) bool {
	if requested.Profile == ReusableBuilderProfile && requested.ImagePolicy == "" {
		requested.ImagePolicy = actual.ImagePolicy
	}
	return builderRequestSHA(actual) == builderRequestSHA(requested)
}

func (r *Registry) reviewReusableBuilderImage(ctx context.Context, q BuilderStorageRequest) (*runtimeimage.ReusableImage, error) {
	if q.Profile != ReusableBuilderProfile {
		return nil, nil
	}
	var raw []byte
	if err := r.db.QueryRowContext(ctx, "SELECT description FROM artifacts WHERE kind='image' AND digest=?", q.Spec.ImageSHA256).Scan(&raw); err != nil {
		return nil, errors.Join(ErrBuilderStorage, runtimeimage.ErrReusableImage, fmt.Errorf("image sha256:%s is not an imported artifact", q.Spec.ImageSHA256), err)
	}
	var description runtimeimage.Description
	if json.Unmarshal(raw, &description) != nil || description.Kind != runtimeimage.ImageKind || description.ManifestSHA256 != q.Spec.ImageSHA256 {
		return nil, errors.Join(ErrBuilderStorage, runtimeimage.ErrReusableImage, fmt.Errorf("imported artifact sha256:%s does not describe that image", q.Spec.ImageSHA256))
	}
	object, err := artifactObject(description)
	if err != nil {
		return nil, errors.Join(ErrBuilderStorage, runtimeimage.ErrReusableImage, err)
	}
	bundle, err := runtimeimage.ReadBundle(filepath.Join(r.directory, "artifacts", object), runtimeimage.ImageKind)
	if err != nil || bundle.Description().ManifestSHA256 != q.Spec.ImageSHA256 {
		return nil, errors.Join(ErrBuilderStorage, runtimeimage.ErrReusableImage, fmt.Errorf("stored image bundle for sha256:%s is unreadable or differs", q.Spec.ImageSHA256), err)
	}
	review, err := bundle.ReviewReusableImage()
	if err != nil {
		return nil, errors.Join(ErrBuilderStorage, err)
	}
	return &review, nil
}
