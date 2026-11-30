package baseinputs

import (
	"context"
	"errors"
	"strings"

	"github.com/fairly-certain/somewhere/runtime/internal/baseverify"
)

type repositoryProbe struct {
	ref, oid     string
	content      []byte
	allowPending bool
}

func (p repositoryProbe) inspect(ctx context.Context, directory string) (bool, error) {
	_, err := git(ctx, directory, "show-ref", "--verify", "--quiet", p.ref)
	exists := err == nil
	if err != nil {
		var failure *gitFailure
		if !errors.As(err, &failure) || failure.status != 1 {
			return false, err
		}
	}
	if exists {
		value, err := git(ctx, directory, "rev-parse", "--verify", p.ref)
		if err != nil {
			return false, err
		}
		if value != p.oid {
			return false, errors.New("repository contains another clone's verification write")
		}
	}
	if !exists && !p.allowPending {
		return false, errors.New("cold repository lost its verification reference")
	}
	// A known object may survive an interrupted update-ref. Only its exact tag
	// bytes are admitted, never an arbitrary dangling object or extra reference.
	content, err := git(ctx, directory, "cat-file", "tag", p.oid)
	if err != nil {
		var failure *gitFailure
		if !exists && p.allowPending && errors.As(err, &failure) && failure.status == 128 {
			return exists, nil
		}
		return false, errors.Join(baseverify.ErrInspection, err)
	}
	if content != strings.TrimSpace(string(p.content)) {
		return false, errors.New("verification tag object differs from its fixed challenge")
	}
	return exists, nil
}
