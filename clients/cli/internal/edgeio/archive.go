// Package edgeio provides stateless local tar/gzip archive creation, safe extraction,
// and SHA-256 byte-piping helpers for thin CLI sync and stream commands.
package edgeio

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
)

// MaxExtractFileBytes caps the size of any single file extracted from a remote archive.
const MaxExtractFileBytes int64 = 512 << 20

// ArchiveSummary records deterministic metrics for a packed or extracted archive.
type ArchiveSummary struct {
	Files  int    `json:"files" yaml:"files"`
	Bytes  int64  `json:"bytes" yaml:"bytes"`
	SHA256 string `json:"sha256" yaml:"sha256"`
}

// CopyWithDigest copies src into dst while returning the byte count and hex SHA-256 digest.
func CopyWithDigest(dst io.Writer, src io.Reader) (int64, string, error) {
	hasher := sha256.New()
	n, err := io.Copy(io.MultiWriter(dst, hasher), src)
	if err != nil {
		return n, "", err
	}
	return n, hex.EncodeToString(hasher.Sum(nil)), nil
}

// WriteFileAtomic streams src into path atomically via atomicfile.Write and returns its byte count and hex SHA-256 digest.
func WriteFileAtomic(targetPath string, src io.Reader, mode os.FileMode) (int64, string, error) {
	var buf bytes.Buffer
	n, sum, err := CopyWithDigest(&buf, src)
	if err != nil {
		return n, "", fmt.Errorf("read payload for %s: %w", targetPath, err)
	}
	if err := atomicfile.Write(targetPath, buf.Bytes(), mode, 0o750); err != nil {
		return n, "", fmt.Errorf("write %s: %w", targetPath, err)
	}
	return n, sum, nil
}

// CleanRelativePath validates that rel is a clean, non-empty relative path without traversal.
// Leading and trailing whitespace are preserved because POSIX filenames may contain them.
func CleanRelativePath(rel string) (string, error) {
	if rel == "" {
		return "", errors.New("empty relative path")
	}
	if strings.ContainsRune(rel, 0) {
		return "", fmt.Errorf("path %q contains NUL byte", rel)
	}
	if strings.HasPrefix(rel, "/") || strings.HasPrefix(rel, `\`) {
		return "", fmt.Errorf("absolute path %q is not allowed", rel)
	}
	cleaned := filepath.Clean(filepath.FromSlash(rel))
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, ".."+string(filepath.Separator)) || filepath.IsAbs(cleaned) {
		return "", fmt.Errorf("path %q escapes root", rel)
	}
	return filepath.ToSlash(cleaned), nil
}

// PackFiles writes a deterministic tar.gz archive of relPaths rooted at rootDir into w. The
// folders they are in come first with their own modes: tar makes a folder the archive leaves
// out by its umask, and the guest scripts unpack under one of 0. Only relPaths are counted.
func PackFiles(w io.Writer, rootDir string, relPaths []string) (ArchiveSummary, error) {
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return ArchiveSummary{}, fmt.Errorf("resolve root %s: %w", rootDir, err)
	}
	cleaned := make([]string, 0, len(relPaths))
	for _, raw := range relPaths {
		rel, cleanErr := CleanRelativePath(raw)
		if cleanErr != nil {
			return ArchiveSummary{}, cleanErr
		}
		cleaned = append(cleaned, rel)
	}
	slices.Sort(cleaned)
	cleaned = slices.Compact(cleaned)

	root, err := os.OpenRoot(absRoot)
	if err != nil {
		return ArchiveSummary{}, fmt.Errorf("open root %s: %w", absRoot, err)
	}
	defer func() { _ = root.Close() }()

	hasher := sha256.New()
	cw := &countingWriter{w: io.MultiWriter(w, hasher)}
	gz := gzip.NewWriter(cw)
	tw := tar.NewWriter(gz)

	entries := cleaned
	for _, rel := range cleaned {
		for dir := path.Dir(rel); dir != "."; dir = path.Dir(dir) {
			entries = append(entries, dir)
		}
	}
	slices.Sort(entries)
	entries = slices.Compact(entries)

	var count int
	for _, rel := range entries {
		full := filepath.Join(absRoot, filepath.FromSlash(rel))
		info, statErr := os.Lstat(full)
		if statErr != nil {
			_ = tw.Close()
			_ = gz.Close()
			return ArchiveSummary{}, fmt.Errorf("stat %s: %w", rel, statErr)
		}
		var linkTarget string
		if info.Mode()&os.ModeSymlink != 0 {
			linkTarget, statErr = os.Readlink(full)
			if statErr != nil {
				_ = tw.Close()
				_ = gz.Close()
				return ArchiveSummary{}, fmt.Errorf("readlink %s: %w", rel, statErr)
			}
		}
		hdr, hdrErr := tar.FileInfoHeader(info, linkTarget)
		if hdrErr != nil {
			_ = tw.Close()
			_ = gz.Close()
			return ArchiveSummary{}, fmt.Errorf("tar header %s: %w", rel, hdrErr)
		}
		hdr.Name = rel
		if info.IsDir() {
			hdr.Name += "/"
		}
		if err := tw.WriteHeader(hdr); err != nil {
			_ = tw.Close()
			_ = gz.Close()
			return ArchiveSummary{}, fmt.Errorf("write header %s: %w", rel, err)
		}
		if info.Mode().IsRegular() {
			if err := copyFileToTar(tw, root, filepath.FromSlash(rel)); err != nil {
				_ = tw.Close()
				_ = gz.Close()
				return ArchiveSummary{}, fmt.Errorf("write body %s: %w", rel, err)
			}
		}
		if !info.IsDir() {
			count++
		}
	}
	if err := tw.Close(); err != nil {
		_ = gz.Close()
		return ArchiveSummary{}, fmt.Errorf("close tar writer: %w", err)
	}
	if err := gz.Close(); err != nil {
		return ArchiveSummary{}, fmt.Errorf("close gzip writer: %w", err)
	}
	return ArchiveSummary{
		Files:  count,
		Bytes:  cw.n,
		SHA256: hex.EncodeToString(hasher.Sum(nil)),
	}, nil
}

// ExtractArchive safely extracts a tar.gz stream into destDir, rejecting path traversal.
func ExtractArchive(r io.Reader, destDir string) (ArchiveSummary, error) {
	absDest, err := filepath.Abs(destDir)
	if err != nil {
		return ArchiveSummary{}, fmt.Errorf("resolve destination %s: %w", destDir, err)
	}
	if err := os.MkdirAll(absDest, 0o750); err != nil {
		return ArchiveSummary{}, fmt.Errorf("create destination %s: %w", absDest, err)
	}
	hasher := sha256.New()
	cr := &countingReader{r: io.TeeReader(r, hasher)}
	gz, err := gzip.NewReader(cr)
	if err != nil {
		return ArchiveSummary{}, fmt.Errorf("open gzip stream: %w", err)
	}
	defer func() { _ = gz.Close() }()
	tr := tar.NewReader(gz)

	var count int
	for {
		hdr, nextErr := tr.Next()
		if errors.Is(nextErr, io.EOF) {
			break
		}
		if nextErr != nil {
			return ArchiveSummary{}, fmt.Errorf("read tar entry: %w", nextErr)
		}
		rel, cleanErr := CleanRelativePath(hdr.Name)
		if cleanErr != nil {
			return ArchiveSummary{}, fmt.Errorf("unsafe archive entry %q: %w", hdr.Name, cleanErr)
		}
		target := filepath.Join(absDest, filepath.FromSlash(rel))
		if !withinRoot(absDest, target) {
			return ArchiveSummary{}, fmt.Errorf("archive entry %q escapes %s", hdr.Name, absDest)
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o750); err != nil {
				return ArchiveSummary{}, fmt.Errorf("mkdir %s: %w", rel, err)
			}
		case tar.TypeReg:
			if hdr.Size > MaxExtractFileBytes {
				return ArchiveSummary{}, fmt.Errorf("archive entry %q exceeds max size (%d bytes)", rel, MaxExtractFileBytes)
			}
			mode := hdr.FileInfo().Mode().Perm()
			if mode == 0 {
				mode = 0o644
			}
			limited := io.LimitReader(tr, MaxExtractFileBytes+1)
			written, _, writeErr := WriteFileAtomic(target, limited, mode)
			if writeErr != nil {
				return ArchiveSummary{}, writeErr
			}
			if written > MaxExtractFileBytes {
				_ = os.Remove(target)
				return ArchiveSummary{}, fmt.Errorf("archive entry %q exceeded max size", rel)
			}
			count++
		case tar.TypeSymlink:
			link := filepath.ToSlash(hdr.Linkname)
			if filepath.IsAbs(hdr.Linkname) || strings.HasPrefix(link, "/") {
				return ArchiveSummary{}, fmt.Errorf("unsafe symlink %q -> %q", rel, hdr.Linkname)
			}
			joined := path.Clean(path.Join(path.Dir(rel), link))
			if joined == ".." || strings.HasPrefix(joined, "../") {
				return ArchiveSummary{}, fmt.Errorf("unsafe symlink %q -> %q", rel, hdr.Linkname)
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
				return ArchiveSummary{}, fmt.Errorf("mkdir for symlink %s: %w", rel, err)
			}
			_ = os.Remove(target)
			if err := os.Symlink(hdr.Linkname, target); err != nil {
				return ArchiveSummary{}, fmt.Errorf("symlink %s: %w", rel, err)
			}
			count++
		default:
			return ArchiveSummary{}, fmt.Errorf("unsupported tar entry type %d for %q", hdr.Typeflag, rel)
		}
	}
	return ArchiveSummary{
		Files:  count,
		Bytes:  cr.n,
		SHA256: hex.EncodeToString(hasher.Sum(nil)),
	}, nil
}

func copyFileToTar(dst io.Writer, root *os.Root, rel string) error {
	f, err := root.Open(rel)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	_, err = io.Copy(dst, f)
	return err
}

func withinRoot(root, candidate string) bool {
	rel, err := filepath.Rel(root, candidate)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}
