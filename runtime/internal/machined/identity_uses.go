package machined

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

func credentialIdentityIDs(data []byte) (identityAllocations, error) {
	var result identityAllocations
	seen := map[string]bool{}
	for line := range strings.SplitSeq(string(data), "\n") {
		key, value, found := strings.Cut(line, ":")
		if !found {
			continue
		}
		if key != "Uid" && key != "Gid" && key != "Groups" {
			continue
		}
		fields := strings.Fields(value)
		if seen[key] || key != "Groups" && len(fields) != 4 {
			return result, ErrHostIdentity
		}
		seen[key] = true
		for _, field := range fields {
			value, err := strconv.ParseUint(field, 10, 32)
			if err != nil {
				return result, ErrHostIdentity
			}
			if key == "Uid" {
				result.UIDs = append(result.UIDs, uint32(value))
			} else {
				result.GIDs = append(result.GIDs, uint32(value))
			}
		}
	}
	if len(seen) != 3 {
		return result, ErrHostIdentity
	}
	return result, nil
}
func identityDirectoryNames(root *os.Root) ([]string, error) {
	file, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	return file.Readdirnames(-1)
}
func vanishedIdentityTask(err error) bool {
	return errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ESRCH)
}
func liveHostIdentityIDs(ctx context.Context) (identityAllocations, error) {
	var result identityAllocations
	proc, err := os.OpenRoot("/proc")
	if err != nil {
		return result, err
	}
	defer func() { _ = proc.Close() }()
	processes, err := identityDirectoryNames(proc)
	if err != nil {
		return result, err
	}
	for _, pid := range processes {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		if _, err := strconv.ParseUint(pid, 10, 32); err != nil {
			continue
		}
		tasks, err := proc.OpenRoot(pid + "/task")
		if vanishedIdentityTask(err) {
			continue
		}
		if err != nil {
			return result, err
		}
		names, err := identityDirectoryNames(tasks)
		if err != nil {
			_ = tasks.Close()
			if vanishedIdentityTask(err) {
				continue
			}
			return result, err
		}
		for _, tid := range names {
			if err := ctx.Err(); err != nil {
				_ = tasks.Close()
				return result, err
			}
			if _, err := strconv.ParseUint(tid, 10, 32); err != nil {
				_ = tasks.Close()
				return result, ErrHostIdentity
			}
			data, err := tasks.ReadFile(tid + "/status")
			if vanishedIdentityTask(err) {
				continue
			}
			if err != nil {
				_ = tasks.Close()
				return result, err
			}
			ids, err := credentialIdentityIDs(data)
			if err != nil {
				_ = tasks.Close()
				return result, err
			}
			result.UIDs = append(result.UIDs, ids.UIDs...)
			result.GIDs = append(result.GIDs, ids.GIDs...)
		}
		if err := tasks.Close(); err != nil {
			return result, err
		}
	}
	return result, nil
}
func managedHostIdentityIDs(ctx context.Context, directory string) (identityAllocations, error) {
	var result identityAllocations
	if directory == "" {
		return result, ErrHostIdentity
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return result, err
	}
	defer func() { _ = root.Close() }()
	err = fs.WalkDir(root.FS(), ".", func(_ string, entry fs.DirEntry, walkErr error) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if vanishedIdentityTask(walkErr) {
			return nil
		}
		if walkErr != nil {
			return walkErr
		}
		info, err := entry.Info()
		if vanishedIdentityTask(err) {
			return nil
		}
		if err != nil {
			return err
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return ErrHostIdentity
		}
		result.UIDs = append(result.UIDs, stat.Uid)
		result.GIDs = append(result.GIDs, stat.Gid)
		return nil
	})
	return result, err
}
