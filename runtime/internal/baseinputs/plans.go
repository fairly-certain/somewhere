package baseinputs

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// publishPlan shares private ownership, exclusion and immutable retry policy
// between checked metadata approval producers.
func publishPlan(ctx context.Context, directory, name string, data []byte) (string, error) {
	if len(data) > 1<<20 {
		return "", errors.New("plan exceeds the metadata size limit")
	}
	if !filepath.IsAbs(directory) || filepath.Clean(directory) != directory {
		return "", errors.New("plan directory must be a clean absolute path")
	}
	created := false
	if err := os.Mkdir(directory, 0o700); err == nil {
		created = true
	} else if !errors.Is(err, os.ErrExist) {
		return "", err
	}
	root, err := privateDirectory(directory)
	if err != nil {
		return "", err
	}
	defer func() { _ = root.Close() }()
	if !created {
		marker, err := openFile(root, "plan.lock", 0o600)
		if err != nil {
			return "", fmt.Errorf("existing plan directory has no owned producer marker: %w", err)
		}
		_ = marker.Close()
	}
	lease, err := lock(ctx, root, "plan.lock")
	if err != nil {
		return "", err
	}
	defer func() { _ = lease.Close() }()
	if err := checkPlanNames(root, name, true); err != nil {
		return "", err
	}
	if err := clearPending(root, name); err != nil {
		return "", err
	}
	if current, err := readSmall(root, name); err == nil {
		if !bytes.Equal(current, data) {
			return "", errors.New("existing plan differs; select a new directory")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	} else if err := publishFile(root, name, bytes.NewReader(data)); err != nil {
		return "", err
	}
	return sum(data), nil
}

func checkPlanNames(root *os.Root, name string, pending bool) error {
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.Name() != name && entry.Name() != "plan.lock" && (!pending || entry.Name() != name+".pending") {
			return errors.New("plan directory contains unrelated files")
		}
	}
	if _, err := root.Lstat("plan.lock"); err == nil {
		file, err := openFile(root, "plan.lock", 0o600)
		if err != nil {
			return err
		}
		info, err := file.Stat()
		_ = file.Close()
		if err != nil || info.Size() != 0 {
			return errors.New("invalid plan producer lock")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func readApprovedPlan(ctx context.Context, directory, name, approved string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !digestPattern.MatchString(approved) {
		return nil, errors.New("an approved plan SHA-256 is required")
	}
	root, err := privateDirectory(directory)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	if err := checkPlanNames(root, name, false); err != nil {
		return nil, err
	}
	data, err := readSmall(root, name)
	if err != nil {
		return nil, err
	}
	if sum(data) != approved {
		return nil, errors.New("plan differs from approved bytes")
	}
	return data, nil
}
