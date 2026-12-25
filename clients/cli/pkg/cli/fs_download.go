package cli

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
)

// fsReadChunkBytes bounds one bounded-exec download range (2 MiB raw -> ~2.8 MB base64),
// keeping every JSON-wrapped provider response below the 4 MiB a provider reads into memory.
var fsReadChunkBytes int64 = 2 * 1024 * 1024

// fsReadMinChunkBytes is the floor when adapting chunk size downward after SW_BROKER_BODY_LIMIT.
var fsReadMinChunkBytes int64 = 16 * 1024

// fsReadMaxChunkConcurrency caps concurrent range-read execs per download. A provider's
// own per-sandbox limit queues any it will not run at once.
var fsReadMaxChunkConcurrency = 4

// fsReadMaxChunkRetries bounds per-chunk retries on transient, rate-limit, or integrity errors.
var fsReadMaxChunkRetries = 3

// fsReadRetryBaseDelay is the base exponential backoff delay between chunk retries.
var fsReadRetryBaseDelay = 250 * time.Millisecond

type verifiedDownloadRequest struct {
	Machine            string
	LocalHost          string
	RemotePath         string
	LocalPath          string
	ExpandRelativeHome bool
	Resume             bool
	TimeoutSeconds     int
	Arg0               string
}

type verifiedDownloadResult struct {
	Machine      string
	Bytes        int64
	ResumedBytes int64
	SHA256       string
	Mode         os.FileMode
	Chunks       int
	Route        string
}

func parseOptionalOctalMode(fields []string, idx int) os.FileMode {
	if len(fields) <= idx {
		return 0
	}
	parsed, err := strconv.ParseUint(strings.TrimSpace(fields[idx]), 8, 32)
	if err != nil || parsed == 0 || parsed > 0o777 {
		return 0
	}
	return os.FileMode(parsed)
}

type downloadResumeMetadata struct {
	Version        int               `json:"version"`
	TotalBytes     int64             `json:"total_bytes"`
	ChunkBytes     int64             `json:"chunk_bytes"`
	ExpectedSHA256 string            `json:"expected_sha256"`
	Chunks         map[string]string `json:"chunks"` // chunk index -> lowercase hex SHA-256
}

type downloadChunkTask struct {
	index  int64
	offset int64
	length int64
}

var errDownloadBrokerBodyLimit = errors.New("broker response body limit exceeded")

func isBrokerBodyLimitError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, errDownloadBrokerBodyLimit) {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "SW_BROKER_BODY_LIMIT") ||
		(strings.Contains(msg, "exceeded the ") && strings.Contains(msg, "-byte limit"))
}

// isRetryableTransferError allows retries only for explicitly transient transport,
// rate-limit, timeout, or chunk-integrity faults. Permanent refusals (approval required,
// revoked, unsupported, target absent, unsafe path) never retry.
func isRetryableTransferError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	msg := err.Error()
	for _, permanent := range []string{
		"SW_APPROVAL",
		"SW_DECISION",
		"SW_TRANSFER_REVOKED",
		"SW_PROVIDER_OWNER_REVOKED",
		"SW_PROVIDER_OWNER_CONFLICT",
		"SW_PROVIDER_CREDENTIALS_EXPIRED",
		"SW_ACCESS_",
		"SW_PROVIDER_ACTION_UNSUPPORTED",
		"SW_TRANSFER_UNSUPPORTED",
		"SW_PROVIDER_TARGET_ABSENT",
		"SW_PROVIDER_TARGET_CHANGED",
		"SW_TRANSFER_GENERATION_CHANGED",
		"SW_TRANSFER_PATH_UNSAFE",
		"SW_TRANSFER_NETWORK_FORBIDDEN",
		"SW_TRANSFER_CONFLICT",
		"file not found:",
	} {
		if strings.Contains(msg, permanent) {
			return false
		}
	}
	lower := strings.ToLower(msg)
	for _, transient := range []string{
		"sw_provider_rate_limited",
		"sw_provider_timeout",
		"sw_provider_read_failed",
		"sw_provider_failed",
		"sw_outcome_unknown",
		// How swd words a provider's lost answer. A chunk may be sent twice: it is read, or
		// written whole to a file of its own, and the finished file's digest is checked.
		"outcome unknown",
		"sw_cp_checksum_mismatch",
		"sw_transfer_integrity",
		"http 429",
		"http 502",
		"http 503",
		"http 504",
		"connection reset",
		"broken pipe",
		"unexpected eof",
		"i/o timeout",
	} {
		if strings.Contains(lower, transient) {
			return true
		}
	}
	return false
}

func isHexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func downloadResumePaths(localPath, expectedSHA string) (partPath, metaPath, lockPath string) {
	dir := filepath.Dir(localPath)
	base := filepath.Base(localPath)
	tag := expectedSHA
	if len(tag) > 12 {
		tag = tag[:12]
	}
	prefix := fmt.Sprintf(".%s.sw-dl.%s", base, tag)
	return filepath.Join(dir, prefix+".part"), filepath.Join(dir, prefix+".json"), filepath.Join(dir, prefix+".lock")
}

func tryAcquireDownloadLock(lockPath string) (func(), error) {
	if linfo, lerr := os.Lstat(lockPath); lerr == nil && !linfo.Mode().IsRegular() {
		return nil, clierror.New("SW_TRANSFER_PATH_UNSAFE", fmt.Sprintf("refusing non-regular transfer lock path %q", lockPath))
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600) // #nosec G304 -- private sibling advisory lock
	if err != nil {
		return nil, clierror.New("SW_CP_WRITE_FAILED", fmt.Sprintf("cannot open transfer lock %q", lockPath)).WithCause(err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, clierror.New("SW_TRANSFER_CONFLICT", fmt.Sprintf("another download is already staging %q", lockPath))
		}
		return nil, clierror.New("SW_CP_WRITE_FAILED", fmt.Sprintf("cannot lock %q", lockPath)).WithCause(err)
	}
	// Keep the lock inode stable on disk (never unlink while/after locking) so concurrent
	// openers always contend on the exact same inode.
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}

func loadDownloadResumeMeta(metaPath string) (*downloadResumeMetadata, error) {
	// ast-grep-ignore: no-readfile-in-transfer-cli -- reads small JSON resume sidecar metadata, never file payload bytes
	raw, err := os.ReadFile(metaPath) // #nosec G304 -- private sibling staging sidecar
	if err != nil {
		return nil, err
	}
	var meta downloadResumeMetadata
	if err := json.Unmarshal(raw, &meta); err != nil {
		return nil, err
	}
	if meta.Version != 1 || meta.ChunkBytes <= 0 || !isHexSHA256(meta.ExpectedSHA256) {
		return nil, errors.New("invalid resume metadata")
	}
	if meta.Chunks == nil {
		meta.Chunks = map[string]string{}
	}
	return &meta, nil
}

func saveDownloadResumeMeta(metaPath string, meta *downloadResumeMetadata) error {
	raw, err := json.Marshal(meta)
	if err != nil {
		return err
	}
	return atomicfile.Write(metaPath, raw, 0o600, 0o755)
}

func verifyStagedFileSHA256(f *os.File, expectedBytes int64, expectedSHA string) (int64, string, error) {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return 0, "", err
	}
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return 0, "", err
	}
	gotSHA := hex.EncodeToString(h.Sum(nil))
	if n != expectedBytes {
		return n, gotSHA, clierror.New("SW_CP_CHECKSUM_MISMATCH",
			fmt.Sprintf("downloaded file byte count mismatch: got %d want %d", n, expectedBytes))
	}
	if gotSHA != expectedSHA {
		return n, gotSHA, clierror.New("SW_CP_CHECKSUM_MISMATCH",
			fmt.Sprintf("downloaded file checksum mismatch: got %s want %s (source may have changed during transfer)", gotSHA, expectedSHA))
	}
	return n, gotSHA, nil
}

// downloadVerifiedFileViaDaemonExec pulls a remote regular file over machine.exec.v1
// without buffering large payloads in memory or tripping broker response-size caps.
// Files <= fsReadChunkBytes use a single verified inline exec (falling back cleanly to
// a metadata-only probe + chunked ranges if the provider enforces a smaller broker cap);
// larger files stream fixed ranges directly to a locked private sibling staging file with
// allowlisted retries, adaptive chunk-size halving on SW_BROKER_BODY_LIMIT, optional
// --resume persistence, whole-file disk SHA-256 verification, and atomic publish.
func downloadVerifiedFileViaDaemonExec(
	ctx context.Context,
	access daemonAccess,
	req verifiedDownloadRequest,
) (verifiedDownloadResult, error) {
	chunkSize := fsReadChunkBytes
	if chunkSize <= 0 {
		chunkSize = 2 * 1024 * 1024
	}
	minChunk := fsReadMinChunkBytes
	if minChunk <= 0 {
		minChunk = 16 * 1024
	}
	arg0 := cmpOr(req.Arg0, "forge-cp")
	execTimeout := resolveMachineCPTimeout(req.TimeoutSeconds)

	// Step 1: Preflight probe. Small files (<= chunkSize) return inline in one round trip;
	// larger files return only `CHUNKED <size> <sha256>` so no large base64 enters stdout.
	// Keep argv length at 5 elements for compatibility with existing CLI/mobile test fakes.
	probeScript := `set -e; ` + guestTargetPrefix(req.ExpandRelativeHome) +
		`if [ ! -f "$target" ]; then echo "file not found: $target" >&2; exit 2; fi; ` +
		`size=$(wc -c < "$target" | tr -d '[:space:]'); ` +
		`mode=$(stat -c '%a' "$target" 2>/dev/null || stat -f '%Lp' "$target" 2>/dev/null || echo 0644); ` +
		`tmp="$target"; ` + guestSHA256Snippet + `; ` +
		`if [ "$size" -le ` + strconv.FormatInt(chunkSize, 10) + ` ]; then ` +
		`if [ "$size" -gt 65536 ] && command -v gzip >/dev/null 2>&1; then printf 'INLINE_GZ %s %s %s\n' "$size" "$got_sha" "$mode"; gzip -1 -c < "$target" | base64; ` +
		`else printf 'INLINE %s %s %s\n' "$size" "$got_sha" "$mode"; base64 < "$target"; fi; ` +
		`else printf 'CHUNKED %s %s %s\n' "$size" "$got_sha" "$mode"; fi`

	releaseProbe, waitErr := access.takeTransfer(ctx)
	if waitErr != nil {
		return verifiedDownloadResult{}, waitErr
	}
	var outBuf, errBuf bytes.Buffer
	res, execErr := runDaemonExec(ctx, access, daemonExecRequest{
		Machine:        req.Machine,
		Argv:           []string{"sh", "-c", probeScript, arg0, req.RemotePath},
		TimeoutSeconds: execTimeout,
		LocalHost:      req.LocalHost,
		StdoutWriter:   &outBuf,
		StderrWriter:   &errBuf,
	})
	releaseProbe()
	if execErr != nil {
		// If the inline response itself exceeded a smaller provider broker limit, retry with
		// a metadata-only probe and enter bounded chunked ranges at a reduced chunk size.
		if !isBrokerBodyLimitError(execErr) {
			return verifiedDownloadResult{}, execErr
		}
		metaOnlyScript := `set -e; ` + guestTargetPrefix(req.ExpandRelativeHome) +
			`if [ ! -f "$target" ]; then echo "file not found: $target" >&2; exit 2; fi; ` +
			`size=$(wc -c < "$target" | tr -d '[:space:]'); ` +
			`mode=$(stat -c '%a' "$target" 2>/dev/null || stat -f '%Lp' "$target" 2>/dev/null || echo 0644); ` +
			`tmp="$target"; ` + guestSHA256Snippet + `; ` +
			`printf 'CHUNKED %s %s %s\n' "$size" "$got_sha" "$mode"`
		outBuf.Reset()
		errBuf.Reset()
		res, execErr = runDaemonExec(ctx, access, daemonExecRequest{
			Machine:        req.Machine,
			Argv:           []string{"sh", "-c", metaOnlyScript, arg0, req.RemotePath},
			TimeoutSeconds: execTimeout,
			LocalHost:      req.LocalHost,
			StdoutWriter:   &outBuf,
			StderrWriter:   &errBuf,
		})
		if execErr != nil {
			return verifiedDownloadResult{}, execErr
		}
		chunkSize = max(chunkSize/2, minChunk)
	}
	if res.Status != 0 {
		return verifiedDownloadResult{}, clierror.New(
			"SW_CP_DOWNLOAD_FAILED",
			fmt.Sprintf("guest file read failed (exit %d): %s", res.Status, strings.TrimSpace(errBuf.String()+res.Stderr)),
		)
	}
	resolvedMachine := cmpOr(res.Machine, req.Machine)
	rawOut := outBuf.String()
	if rawOut == "" {
		rawOut = res.Stdout
	}
	headerLine, remainder, hasNewline := strings.Cut(rawOut, "\n")
	headerLine = strings.TrimSpace(headerLine)
	if !hasNewline && !strings.HasPrefix(headerLine, "CHUNKED ") {
		return verifiedDownloadResult{}, clierror.New("SW_CP_DOWNLOAD_FAILED", "unexpected guest response while downloading file")
	}

	// Fast path 1: structured `INLINE <size> <sha256> [mode]\n<base64>` or
	// `INLINE_GZ <size> <sha256> [mode]\n<base64(gzip)>`.
	if strings.HasPrefix(headerLine, "INLINE ") || strings.HasPrefix(headerLine, "INLINE_GZ ") {
		compressed := strings.HasPrefix(headerLine, "INLINE_GZ ")
		fields := strings.Fields(headerLine)
		if len(fields) < 3 || len(fields) > 4 {
			return verifiedDownloadResult{}, clierror.New("SW_CP_DOWNLOAD_FAILED", "malformed inline download header from guest")
		}
		wantSize, parseErr := strconv.ParseInt(fields[1], 10, 64)
		wantSHA := strings.ToLower(fields[2])
		srcMode := parseOptionalOctalMode(fields, 3)
		if parseErr != nil || wantSize < 0 || !isHexSHA256(wantSHA) {
			return verifiedDownloadResult{}, clierror.New("SW_CP_DOWNLOAD_FAILED", "invalid inline download metadata from guest")
		}
		decoded, decErr := io.ReadAll(base64.NewDecoder(base64.StdEncoding, strings.NewReader(remainder)))
		if compressed && decErr == nil {
			decoded, decErr = gunzipInlinePayload(decoded, wantSize)
		}
		if res.Truncated && (decErr != nil || int64(len(decoded)) < wantSize) && wantSize > minChunk {
			// The provider kept only the start of the answer. The header came through, so read
			// the file in ranges small enough for it.
			dlRes, err := downloadChunkedRanges(ctx, access, req, resolvedMachine, wantSize, wantSHA, max(chunkSize/2, minChunk), execTimeout, arg0)
			if err != nil {
				return verifiedDownloadResult{}, err
			}
			dlRes.Mode = srcMode
			return dlRes, nil
		}
		if decErr != nil {
			return verifiedDownloadResult{}, clierror.New("SW_CP_DOWNLOAD_FAILED", "cannot decode downloaded file stream").WithCause(decErr)
		}
		if int64(len(decoded)) != wantSize {
			return verifiedDownloadResult{}, clierror.New("SW_CP_CHECKSUM_MISMATCH",
				fmt.Sprintf("downloaded file byte count mismatch: got %d want %d", len(decoded), wantSize))
		}
		gotSHA := sha256HexBytes(decoded)
		if gotSHA != wantSHA {
			return verifiedDownloadResult{}, clierror.New("SW_CP_CHECKSUM_MISMATCH",
				fmt.Sprintf("downloaded file checksum mismatch: got %s want %s", gotSHA, wantSHA))
		}
		if err := atomicfile.Write(req.LocalPath, decoded, 0o644, 0o755); err != nil {
			return verifiedDownloadResult{}, clierror.New("SW_CP_WRITE_FAILED", fmt.Sprintf("cannot write %q", req.LocalPath)).WithCause(err)
		}
		return verifiedDownloadResult{
			Machine: resolvedMachine,
			Bytes:   int64(len(decoded)),
			SHA256:  gotSHA,
			Mode:    srcMode,
			Chunks:  1,
			Route:   "exec-inline",
		}, nil
	}

	// Fast path 2: legacy bare `<sha256>\n<base64>` (compatibility with older/test fakes).
	if isHexSHA256(headerLine) {
		wantSHA := strings.ToLower(headerLine)
		decoded, decErr := io.ReadAll(base64.NewDecoder(base64.StdEncoding, strings.NewReader(remainder)))
		if decErr != nil {
			return verifiedDownloadResult{}, clierror.New("SW_CP_DOWNLOAD_FAILED", "cannot decode downloaded file stream").WithCause(decErr)
		}
		gotSHA := sha256HexBytes(decoded)
		if gotSHA != wantSHA {
			return verifiedDownloadResult{}, clierror.New("SW_CP_CHECKSUM_MISMATCH",
				fmt.Sprintf("downloaded file checksum mismatch: got %s want %s", gotSHA, wantSHA))
		}
		if err := atomicfile.Write(req.LocalPath, decoded, 0o644, 0o755); err != nil {
			return verifiedDownloadResult{}, clierror.New("SW_CP_WRITE_FAILED", fmt.Sprintf("cannot write %q", req.LocalPath)).WithCause(err)
		}
		return verifiedDownloadResult{
			Machine: resolvedMachine,
			Bytes:   int64(len(decoded)),
			SHA256:  gotSHA,
			Chunks:  1,
			Route:   "exec-inline",
		}, nil
	}

	// Chunked path: `CHUNKED <size> <sha256> [mode]`
	if !strings.HasPrefix(headerLine, "CHUNKED ") {
		return verifiedDownloadResult{}, clierror.New("SW_CP_DOWNLOAD_FAILED", fmt.Sprintf("unexpected guest download header: %q", headerLine))
	}
	fields := strings.Fields(headerLine)
	if len(fields) < 3 || len(fields) > 4 {
		return verifiedDownloadResult{}, clierror.New("SW_CP_DOWNLOAD_FAILED", "malformed chunked download header from guest")
	}
	totalBytes, parseErr := strconv.ParseInt(fields[1], 10, 64)
	wantSHA := strings.ToLower(fields[2])
	srcMode := parseOptionalOctalMode(fields, 3)
	if parseErr != nil || totalBytes < 0 || !isHexSHA256(wantSHA) {
		return verifiedDownloadResult{}, clierror.New("SW_CP_DOWNLOAD_FAILED", "invalid chunked download metadata from guest")
	}
	if totalBytes == 0 {
		emptySHA := sha256HexBytes(nil)
		if wantSHA != emptySHA {
			return verifiedDownloadResult{}, clierror.New("SW_CP_CHECKSUM_MISMATCH",
				fmt.Sprintf("downloaded file checksum mismatch: got %s want %s", emptySHA, wantSHA))
		}
		if err := atomicfile.Write(req.LocalPath, nil, 0o644, 0o755); err != nil {
			return verifiedDownloadResult{}, clierror.New("SW_CP_WRITE_FAILED", fmt.Sprintf("cannot write %q", req.LocalPath)).WithCause(err)
		}
		return verifiedDownloadResult{
			Machine: resolvedMachine,
			Bytes:   0,
			SHA256:  emptySHA,
			Mode:    srcMode,
			Chunks:  0,
			Route:   "exec-ranges",
		}, nil
	}

	dlRes, err := downloadChunkedRanges(ctx, access, req, resolvedMachine, totalBytes, wantSHA, chunkSize, execTimeout, arg0)
	if err != nil {
		return verifiedDownloadResult{}, err
	}
	dlRes.Mode = srcMode
	return dlRes, nil
}

func gunzipInlinePayload(compressed []byte, wantSize int64) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return nil, err
	}
	defer func() { _ = zr.Close() }()
	raw, err := io.ReadAll(io.LimitReader(zr, wantSize+1))
	if err != nil {
		return nil, err
	}
	if err := zr.Close(); err != nil {
		return nil, err
	}
	return raw, nil
}

func downloadChunkedRanges(
	ctx context.Context,
	access daemonAccess,
	req verifiedDownloadRequest,
	resolvedMachine string,
	totalBytes int64,
	wantSHA string,
	initialChunkSize int64,
	execTimeout int,
	arg0 string,
) (verifiedDownloadResult, error) {
	dir := filepath.Dir(req.LocalPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return verifiedDownloadResult{}, clierror.New("SW_CP_WRITE_FAILED", fmt.Sprintf("cannot create destination directory %q", dir)).WithCause(err)
	}

	var (
		stagePath    string
		metaPath     string
		stageFile    *os.File
		meta         *downloadResumeMetadata
		chunkSize    = initialChunkSize
		resumedSet   = map[int64]bool{}
		resumedBytes int64
		keepStaging  = req.Resume
		releaseLock  func()
	)

	if req.Resume {
		var lockPath string
		stagePath, metaPath, lockPath = downloadResumePaths(req.LocalPath, wantSHA)
		var lockErr error
		releaseLock, lockErr = tryAcquireDownloadLock(lockPath)
		if lockErr != nil {
			return verifiedDownloadResult{}, lockErr
		}
		if linfo, lerr := os.Lstat(stagePath); lerr == nil && !linfo.Mode().IsRegular() {
			releaseLock()
			return verifiedDownloadResult{}, clierror.New("SW_TRANSFER_PATH_UNSAFE", fmt.Sprintf("refusing non-regular staging path %q", stagePath))
		}
		if linfo, lerr := os.Lstat(metaPath); lerr == nil && !linfo.Mode().IsRegular() {
			releaseLock()
			return verifiedDownloadResult{}, clierror.New("SW_TRANSFER_PATH_UNSAFE", fmt.Sprintf("refusing non-regular resume metadata path %q", metaPath))
		}
		if loaded, err := loadDownloadResumeMeta(metaPath); err == nil &&
			loaded.TotalBytes == totalBytes &&
			loaded.ExpectedSHA256 == wantSHA {
			if info, statErr := os.Lstat(stagePath); statErr == nil && info.Mode().IsRegular() && info.Size() == totalBytes {
				f, openErr := os.OpenFile(stagePath, os.O_RDWR, 0o600) // #nosec G304 -- private sibling staging file
				if openErr == nil {
					stageFile = f
					meta = loaded
					chunkSize = loaded.ChunkBytes
					// Re-verify each recorded chunk on disk against its stored SHA-256.
					verified := make(map[string]string, len(loaded.Chunks))
					numExisting := (totalBytes + chunkSize - 1) / chunkSize
					buf := make([]byte, chunkSize)
					for idxStr, wantChunkSHA := range loaded.Chunks {
						idx, convErr := strconv.ParseInt(idxStr, 10, 64)
						if convErr != nil || idx < 0 || idx >= numExisting {
							continue
						}
						off := idx * chunkSize
						wantLen := min(chunkSize, totalBytes-off)
						if _, readErr := stageFile.ReadAt(buf[:wantLen], off); readErr != nil {
							continue
						}
						if sha256HexBytes(buf[:wantLen]) == wantChunkSHA {
							verified[idxStr] = wantChunkSHA
							resumedSet[idx] = true
							resumedBytes += wantLen
						}
					}
					meta.Chunks = verified
				}
			}
		}
		if stageFile == nil {
			f, openErr := os.OpenFile(stagePath, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o600) // #nosec G304 -- private sibling staging file
			if openErr != nil {
				releaseLock()
				return verifiedDownloadResult{}, clierror.New("SW_CP_WRITE_FAILED", fmt.Sprintf("cannot create staging file %q", stagePath)).WithCause(openErr)
			}
			if err := f.Truncate(totalBytes); err != nil {
				_ = f.Close()
				_ = os.Remove(stagePath)
				releaseLock()
				return verifiedDownloadResult{}, clierror.New("SW_CP_WRITE_FAILED", fmt.Sprintf("cannot allocate staging file %q", stagePath)).WithCause(err)
			}
			stageFile = f
			meta = &downloadResumeMetadata{
				Version:        1,
				TotalBytes:     totalBytes,
				ChunkBytes:     chunkSize,
				ExpectedSHA256: wantSHA,
				Chunks:         map[string]string{},
			}
			if err := saveDownloadResumeMeta(metaPath, meta); err != nil {
				_ = f.Close()
				_ = os.Remove(stagePath)
				releaseLock()
				return verifiedDownloadResult{}, clierror.New("SW_CP_WRITE_FAILED", fmt.Sprintf("cannot persist resume metadata %q", metaPath)).WithCause(err)
			}
		}
	} else {
		f, err := os.CreateTemp(dir, ".sw-dl-*.part")
		if err != nil {
			return verifiedDownloadResult{}, clierror.New("SW_CP_WRITE_FAILED", fmt.Sprintf("cannot create staging file in %q", dir)).WithCause(err)
		}
		if err := f.Chmod(0o600); err != nil {
			_ = f.Close()
			_ = os.Remove(f.Name())
			return verifiedDownloadResult{}, clierror.New("SW_CP_WRITE_FAILED", "cannot set private permissions on staging file").WithCause(err)
		}
		if err := f.Truncate(totalBytes); err != nil {
			_ = f.Close()
			_ = os.Remove(f.Name())
			return verifiedDownloadResult{}, clierror.New("SW_CP_WRITE_FAILED", "cannot allocate staging file").WithCause(err)
		}
		stagePath = f.Name()
		stageFile = f
		meta = &downloadResumeMetadata{
			Version:        1,
			TotalBytes:     totalBytes,
			ChunkBytes:     chunkSize,
			ExpectedSHA256: wantSHA,
			Chunks:         map[string]string{},
		}
	}

	committed := false
	defer func() {
		if stageFile != nil {
			_ = stageFile.Close()
		}
		if !committed && !keepStaging {
			_ = os.Remove(stagePath)
			if metaPath != "" {
				_ = os.Remove(metaPath)
			}
		}
		if releaseLock != nil {
			releaseLock()
		}
	}()

	minChunk := fsReadMinChunkBytes
	if minChunk <= 0 {
		minChunk = 16 * 1024
	}
	// Prefer python3 exact seek/read (handles arbitrary offsets and partial OS reads without
	// pipeline error masking); otherwise probe iflag=fullblock support cleanly on /dev/null
	// before reading so a real I/O error on fullblock dd never falls back to short-read dd.
	readChunkScript := `set -e; ` + guestTargetPrefix(req.ExpandRelativeHome) +
		`if [ ! -f "$target" ]; then echo "file not found: $target" >&2; exit 2; fi; ` +
		`if command -v python3 >/dev/null 2>&1; then ` +
		`python3 -c 'import base64,sys; f=open(sys.argv[1],"rb"); f.seek(int(sys.argv[2])); b=f.read(int(sys.argv[3])); f.close(); sys.stdout.write(base64.b64encode(b).decode("ascii"))' "$target" "$2" "$3"; ` +
		`else ` +
		`tmp_c="${TMPDIR:-/tmp}/.sw-dl-c.$$"; trap 'rm -f "$tmp_c"' EXIT; ` +
		`if dd if=/dev/null of=/dev/null bs=1 count=0 iflag=fullblock 2>/dev/null; then ` +
		`dd if="$target" of="$tmp_c" bs="$4" skip="$5" count=1 iflag=fullblock 2>/dev/null; ` +
		`else dd if="$target" of="$tmp_c" bs="$4" skip="$5" count=1 2>/dev/null; fi; ` +
		`base64 < "$tmp_c"; fi`

	// Outer loop allows adaptive chunk-size halving if a provider hits SW_BROKER_BODY_LIMIT
	// or returns only the first part of a chunk.
	for {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return verifiedDownloadResult{}, ctxErr
		}
		numChunks := (totalBytes + chunkSize - 1) / chunkSize
		var pending []downloadChunkTask
		for idx := int64(0); idx < numChunks; idx++ {
			if _, ok := meta.Chunks[strconv.FormatInt(idx, 10)]; ok {
				continue
			}
			off := idx * chunkSize
			length := min(chunkSize, totalBytes-off)
			pending = append(pending, downloadChunkTask{index: idx, offset: off, length: length})
		}

		if len(pending) == 0 {
			break
		}

		maxConc := fsReadMaxChunkConcurrency
		if maxConc <= 0 {
			maxConc = 1
		}
		workers := min(maxConc, len(pending))
		maxRetries := fsReadMaxChunkRetries
		if maxRetries < 0 {
			maxRetries = 0
		}

		var (
			mu              sync.Mutex
			firstErr        error
			sawBodyLimit    bool
			sawPermanentErr bool
			nextTaskIdx     atomic.Int64
			wg              sync.WaitGroup
			roundCtx, end   = context.WithCancel(ctx)
		)

		recordErr := func(err error, bodyLimit bool, permanent bool) {
			mu.Lock()
			if bodyLimit {
				sawBodyLimit = true
			}
			if permanent {
				sawPermanentErr = true
			}
			if firstErr == nil {
				firstErr = err
			} else if permanent && isBrokerBodyLimitError(firstErr) {
				// Permanent failures take precedence over a concurrent body-limit signal.
				firstErr = err
			}
			mu.Unlock()
			end()
		}

		for range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					if roundCtx.Err() != nil {
						return
					}
					pos := int(nextTaskIdx.Add(1) - 1)
					if pos >= len(pending) {
						return
					}
					task := pending[pos]
					var lastErr error
					succeeded := false
					for attempt := 0; attempt <= maxRetries; attempt++ {
						if roundCtx.Err() != nil {
							return
						}
						if attempt > 0 {
							delay := fsReadRetryBaseDelay << min(attempt-1, 4)
							timer := time.NewTimer(delay)
							select {
							case <-roundCtx.Done():
								timer.Stop()
								return
							case <-timer.C:
							}
						}
						release, waitErr := access.takeTransfer(roundCtx)
						if waitErr != nil {
							return
						}
						var cOut, cErr bytes.Buffer
						cRes, cExecErr := runDaemonExec(roundCtx, access, daemonExecRequest{
							Machine: resolvedMachine,
							Argv: []string{
								"sh", "-c", readChunkScript, arg0,
								req.RemotePath,
								strconv.FormatInt(task.offset, 10),
								strconv.FormatInt(task.length, 10),
								strconv.FormatInt(chunkSize, 10),
								strconv.FormatInt(task.index, 10),
							},
							TimeoutSeconds: execTimeout,
							LocalHost:      req.LocalHost,
							StdoutWriter:   &cOut,
							StderrWriter:   &cErr,
						})
						release()
						if cExecErr != nil {
							if isBrokerBodyLimitError(cExecErr) {
								recordErr(cExecErr, true, false)
								return
							}
							if roundCtx.Err() != nil && ctx.Err() == nil {
								// Another worker ended this round, for example to halve the chunks, and its
								// error is recorded. What cancelling did to this exec has several names
								// (SW_EXEC_CANCELLED, a failed request to swd), and none is permanent. A real
								// refusal comes back when the next round asks for this chunk again.
								return
							}
							lastErr = cExecErr
							if !isRetryableTransferError(cExecErr) {
								recordErr(cExecErr, false, true)
								return
							}
							continue
						}
						if cRes.Status != 0 {
							errText := strings.TrimSpace(cErr.String() + cRes.Stderr)
							lastErr = clierror.New("SW_CP_DOWNLOAD_FAILED",
								fmt.Sprintf("chunk %d read failed (exit %d): %s", task.index, cRes.Status, errText))
							// Only retry explicit transient guest timeout/signal exits (124, 137, 143).
							if cRes.Status != 124 && cRes.Status != 137 && cRes.Status != 143 {
								recordErr(lastErr, false, true)
								return
							}
							continue
						}
						rawB64 := cOut.String()
						if rawB64 == "" {
							rawB64 = cRes.Stdout
						}
						decoded, decErr := io.ReadAll(base64.NewDecoder(base64.StdEncoding, strings.NewReader(rawB64)))
						// Some providers keep only the first part of a command's output (InstaBox: 1 MiB)
						// and say so instead of failing. The same range would be cut again. swd also says so
						// when it kept only part for the operation's result, though all of it came here.
						if cRes.Truncated && (decErr != nil || int64(len(decoded)) < task.length) && chunkSize > minChunk {
							recordErr(clierror.New("SW_CP_DOWNLOAD_FAILED",
								fmt.Sprintf("chunk %d was cut short: %s returns less than %d bytes of output", task.index, resolvedMachine, chunkSize)), true, false)
							return
						}
						if decErr != nil {
							lastErr = clierror.New("SW_CP_CHECKSUM_MISMATCH",
								fmt.Sprintf("chunk %d base64 decode failed", task.index)).WithCause(decErr)
							continue
						}
						if int64(len(decoded)) != task.length {
							lastErr = clierror.New("SW_CP_CHECKSUM_MISMATCH",
								fmt.Sprintf("chunk %d length mismatch: got %d want %d", task.index, len(decoded), task.length))
							continue
						}
						if _, writeErr := stageFile.WriteAt(decoded, task.offset); writeErr != nil {
							recordErr(clierror.New("SW_CP_WRITE_FAILED", fmt.Sprintf("cannot write chunk %d to staging file", task.index)).WithCause(writeErr), false, true)
							return
						}
						chunkSHA := sha256HexBytes(decoded)
						mu.Lock()
						meta.Chunks[strconv.FormatInt(task.index, 10)] = chunkSHA
						var persistErr error
						if metaPath != "" {
							persistErr = saveDownloadResumeMeta(metaPath, meta)
						}
						mu.Unlock()
						if persistErr != nil {
							recordErr(clierror.New("SW_CP_WRITE_FAILED", fmt.Sprintf("cannot persist resume checkpoint for chunk %d", task.index)).WithCause(persistErr), false, true)
							return
						}
						succeeded = true
						break
					}
					if !succeeded {
						recordErr(lastErr, false, false)
						return
					}
				}
			}()
		}
		wg.Wait()
		end()

		// Explicitly check parent context cancellation so a cancelled run can never
		// proceed to verification/publication (even for an all-zero preallocated file).
		if ctxErr := ctx.Err(); ctxErr != nil {
			if keepStaging && metaPath != "" {
				if err := stageFile.Sync(); err != nil {
					return verifiedDownloadResult{}, fmt.Errorf("%w (staging sync failed: %w)", ctxErr, err)
				}
				if err := saveDownloadResumeMeta(metaPath, meta); err != nil {
					return verifiedDownloadResult{}, fmt.Errorf("%w (resume metadata persist failed: %w)", ctxErr, err)
				}
			}
			return verifiedDownloadResult{}, ctxErr
		}

		if firstErr == nil {
			break
		}
		if sawBodyLimit && !sawPermanentErr && chunkSize > minChunk {
			nextChunkSize := max(chunkSize/2, minChunk)
			if nextChunkSize < chunkSize {
				prevChunks := meta.Chunks
				rebuilt := make(map[string]string)
				nextResumedSet := make(map[int64]bool)
				var nextResumedBytes int64
				if chunkSize%nextChunkSize == 0 {
					buf := make([]byte, nextChunkSize)
					ratio := chunkSize / nextChunkSize
					for oldIdxStr := range prevChunks {
						oldIdx, convErr := strconv.ParseInt(oldIdxStr, 10, 64)
						if convErr != nil {
							continue
						}
						for sub := int64(0); sub < ratio; sub++ {
							newIdx := oldIdx*ratio + sub
							off := newIdx * nextChunkSize
							if off >= totalBytes {
								break
							}
							wantLen := min(nextChunkSize, totalBytes-off)
							if _, err := stageFile.ReadAt(buf[:wantLen], off); err == nil {
								rebuilt[strconv.FormatInt(newIdx, 10)] = sha256HexBytes(buf[:wantLen])
								if resumedSet[oldIdx] {
									nextResumedSet[newIdx] = true
									nextResumedBytes += wantLen
								}
							}
						}
					}
				}
				chunkSize = nextChunkSize
				resumedSet = nextResumedSet
				resumedBytes = nextResumedBytes
				meta.ChunkBytes = chunkSize
				meta.Chunks = rebuilt
				if metaPath != "" {
					if err := saveDownloadResumeMeta(metaPath, meta); err != nil {
						return verifiedDownloadResult{}, clierror.New("SW_CP_WRITE_FAILED", fmt.Sprintf("cannot persist resized resume metadata %q", metaPath)).WithCause(err)
					}
				}
				continue
			}
		}
		if keepStaging && metaPath != "" {
			if err := stageFile.Sync(); err != nil {
				return verifiedDownloadResult{}, clierror.New("SW_CP_WRITE_FAILED", "cannot sync partial staging file").WithCause(err)
			}
			if err := saveDownloadResumeMeta(metaPath, meta); err != nil {
				return verifiedDownloadResult{}, clierror.New("SW_CP_WRITE_FAILED", fmt.Sprintf("cannot persist resume metadata %q", metaPath)).WithCause(err)
			}
		}
		return verifiedDownloadResult{}, firstErr
	}

	// Ensure every single planned chunk index completed before final verification and publication.
	totalChunks64 := (totalBytes + chunkSize - 1) / chunkSize
	for idx := int64(0); idx < totalChunks64; idx++ {
		if _, ok := meta.Chunks[strconv.FormatInt(idx, 10)]; !ok {
			return verifiedDownloadResult{}, clierror.New("SW_CP_DOWNLOAD_FAILED",
				fmt.Sprintf("incomplete download: missing verified chunk %d of %d", idx, totalChunks64))
		}
	}

	// Whole-file verification directly from disk (bounded RAM).
	verifiedBytes, gotSHA, verifyErr := verifyStagedFileSHA256(stageFile, totalBytes, wantSHA)
	if verifyErr != nil {
		// Whole-file hash mismatch means source changed or corrupt bytes: do not retain stale resume data.
		keepStaging = false
		return verifiedDownloadResult{}, verifyErr
	}
	if err := stageFile.Sync(); err != nil {
		return verifiedDownloadResult{}, clierror.New("SW_CP_WRITE_FAILED", "cannot sync staging file").WithCause(err)
	}
	if err := stageFile.Close(); err != nil {
		stageFile = nil
		return verifiedDownloadResult{}, clierror.New("SW_CP_WRITE_FAILED", "cannot close staging file").WithCause(err)
	}
	stageFile = nil
	if ctxErr := ctx.Err(); ctxErr != nil {
		return verifiedDownloadResult{}, ctxErr
	}
	if err := atomicfile.Publish(stagePath, req.LocalPath, 0o644); err != nil {
		return verifiedDownloadResult{}, clierror.New("SW_CP_WRITE_FAILED", fmt.Sprintf("cannot publish %q", req.LocalPath)).WithCause(err)
	}
	committed = true
	if metaPath != "" {
		_ = os.Remove(metaPath)
	}

	return verifiedDownloadResult{
		Machine:      resolvedMachine,
		Bytes:        verifiedBytes,
		ResumedBytes: resumedBytes,
		SHA256:       gotSHA,
		Chunks:       int(totalChunks64),
		Route:        "exec-ranges",
	}, nil
}
