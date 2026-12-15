package guestfiles

import (
	"archive/tar"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path"
	"path/filepath"
	"slices"
	"syscall"
	"time"
)

// PushDirectory snapshots a directory into a private uncompressed tar before
// obtaining the guest stream. Unsupported source entries fail before any guest
// command. The receiver replaces the complete destination rather than merging.
func PushDirectory(ctx context.Context, open func(context.Context) (net.Conn, error), local, target string) error {
	if !filepath.IsAbs(target) || filepath.Clean(target) != target {
		return errors.New("guest directory destination must be a clean absolute path")
	}
	info, err := os.Lstat(local)
	if err != nil {
		return err
	}
	if !info.IsDir() || specialTreeMode(info.Mode()) {
		return errors.New("directory upload source must be a real directory with ordinary permission bits")
	}
	root, err := os.OpenRoot(local)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	bound, err := root.Stat(".")
	if err != nil || !sameTreeSource(info, bound) {
		return errors.New("directory upload source changed before opening")
	}
	archive, err := os.CreateTemp("", ".forge-tree-*.tar")
	if err != nil {
		return err
	}
	defer func() { _ = archive.Close(); _ = os.Remove(archive.Name()) }()
	if err := packDirectory(ctx, root, archive); err != nil {
		return err
	}
	if _, err := archive.Seek(0, io.SeekStart); err != nil {
		return err
	}
	return pushOpened(ctx, open, archive, target, info.Mode().Perm(), "receive-directory")
}

type treeSource struct {
	name string
	info os.FileInfo
}

const dirReadBatchSize = 256

func packDirectory(ctx context.Context, root *os.Root, output io.Writer) error {
	archive := tar.NewWriter(output)
	var sources []treeSource
	rootInfo, err := root.Lstat(".")
	if err != nil {
		return err
	}
	if !rootInfo.IsDir() || specialTreeMode(rootInfo.Mode()) {
		return errors.New("directory upload source must be a real directory with ordinary permission bits")
	}
	sources = append(sources, treeSource{".", rootInfo})

	// Explicit iterative DFS reading directories in bounded batches so an oversized
	// flat directory fails at treeEntriesLimit without loading the whole listing into RAM.
	stack := []string{"."}
	for len(stack) > 0 {
		dir := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if err := ctx.Err(); err != nil {
			return err
		}
		remaining := treeEntriesLimit - (len(sources) - 1)
		names, err := readBoundedDirNames(root, dir, remaining)
		if err != nil {
			return err
		}
		var subdirs []string
		for _, entryName := range names {
			if err := ctx.Err(); err != nil {
				return err
			}
			full := entryName
			if dir != "." {
				full = path.Join(dir, entryName)
			}
			if len(sources) > treeEntriesLimit || !validTreePath(full) {
				return errors.New("directory source exceeds the entry, path or depth limit")
			}
			info, err := root.Lstat(full)
			if err != nil {
				return err
			}
			if !info.IsDir() && !info.Mode().IsRegular() || specialTreeMode(info.Mode()) {
				return fmt.Errorf("directory upload refuses non-regular or special source entry %q", full)
			}
			sources = append(sources, treeSource{full, info})
			header := &tar.Header{Name: full, Mode: int64(info.Mode().Perm()), ModTime: time.Unix(0, 0), Format: tar.FormatPAX, Typeflag: tar.TypeDir}
			if !info.IsDir() {
				header.Typeflag, header.Size = tar.TypeReg, info.Size()
			}
			if err := archive.WriteHeader(header); err != nil {
				return err
			}
			if info.IsDir() {
				subdirs = append(subdirs, full)
				continue
			}
			if err := packTreeFile(ctx, root, full, info, archive); err != nil {
				return err
			}
		}
		// Push subdirs in reverse order so DFS pops them in sorted order.
		for i := len(subdirs) - 1; i >= 0; i-- {
			stack = append(stack, subdirs[i])
		}
	}
	for _, source := range sources {
		current, err := root.Lstat(source.name)
		if err != nil || !sameTreeSource(source.info, current) {
			return errors.New("directory upload source changed while archiving")
		}
	}
	return archive.Close()
}

func readBoundedDirNames(root *os.Root, dir string, maxAllowed int) ([]string, error) {
	f, err := root.Open(dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	var names []string
	for {
		batch, readErr := f.Readdirnames(dirReadBatchSize)
		for _, n := range batch {
			if len(names) >= maxAllowed {
				return nil, errors.New("directory source exceeds the entry, path or depth limit")
			}
			names = append(names, n)
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return nil, readErr
		}
	}
	slices.Sort(names)
	return names, nil
}
func packTreeFile(ctx context.Context, root *os.Root, name string, info os.FileInfo, output io.Writer) error {
	file, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	opened, err := file.Stat()
	if err != nil || !sameTreeSource(info, opened) || !opened.Mode().IsRegular() {
		return errors.New("directory source changed before reading a file")
	}
	if _, err := io.CopyN(output, contextReader{ctx, file}, info.Size()); err != nil {
		return err
	}
	current, err := file.Stat()
	if err != nil || !sameTreeSource(info, current) {
		return errors.New("directory source changed while reading a file")
	}
	return nil
}
func sameTreeSource(before, after os.FileInfo) bool {
	return after != nil && os.SameFile(before, after) && before.Mode() == after.Mode() && before.Size() == after.Size() && before.ModTime().Equal(after.ModTime())
}
func specialTreeMode(mode os.FileMode) bool {
	return mode&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0
}
