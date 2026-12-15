package cli

import (
	"bytes"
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
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
)

// fsReadChunkBytes bounds one bounded-exec download range (512 KiB raw -> ~683 KiB base64),
// keeping every JSON-wrapped provider response safely below sw-broker's 4 MiB default buffer.
var fsReadChunkBytes int64 = 512 * 1024

// fsReadMinChunkBytes is the floor when adapting chunk size downward after SW_BROKER_BODY_LIMIT.
var fsReadMinChunkBytes int64 = 16 * 1024

// fsReadMaxChunkConcurrency caps concurrent range-read execs per download so remote
// providers with per-sandbox exec concurrency guards (e.g. Boat) are never saturated.
var fsReadMaxChunkConcurrency = 2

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
	Chunks       int
	Route        string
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

func isRetryableDownloadChunkError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	msg := err.Error()
	if strings.Contains(msg, "SW_TRANSFER_PATH_UNSAFE") || strings.Contains(msg, "file not found:") {
		return false
	}
	return true
}

func isHexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func downloadResumePaths(localPath, expectedSHA string) (partPath, metaPath string) {
	dir := filepath.Dir(localPath)
	base := filepath.Base(localPath)
	tag := expectedSHA
	if len(tag) > 12 {
		tag = tag[:12]
	}
	prefix := fmt.Sprintf(".%s.sw-dl.%s", base, tag)
	return filepath.Join(dir, prefix+".part"), filepath.Join(dir, prefix+".json")
}

func loadDownloadResumeMeta(metaPath string) (*downloadResumeMetadata, error) {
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
// Files <= fsReadChunkBytes use a single verified inline exec; larger files stream
// fixed ranges directly to a private sibling staging file with per-chunk retries,
// adaptive chunk-size halving on SW_BROKER_BODY_LIMIT, optional --resume persistence,
// whole-file disk SHA-256 verification, and atomic rename into req.LocalPath.
func downloadVerifiedFileViaDaemonExec(
	ctx context.Context,
	access daemonAccess,
	req verifiedDownloadRequest,
) (verifiedDownloadResult, error) {
	chunkSize := fsReadChunkBytes
	if chunkSize <= 0 {
		chunkSize = 512 * 1024
	}
	arg0 := cmpOr(req.Arg0, "forge-cp")
	execTimeout := resolveMachineCPTimeout(req.TimeoutSeconds)

	// Step 1: Preflight probe. Small files (<= chunkSize) return inline in one round trip;
	// larger files return only `CHUNKED <size> <sha256>` so no large base64 enters stdout.
	probeScript := `set -e; ` + guestTargetPrefix(req.ExpandRelativeHome) +
		`if [ ! -f "$target" ]; then echo "file not found: $target" >&2; exit 2; fi; ` +
		`size=$(wc -c < "$target" | tr -d '[:space:]'); ` +
		`tmp="$target"; ` + guestSHA256Snippet + `; ` +
		`if [ "$size" -le ` + strconv.FormatInt(chunkSize, 10) + ` ]; then printf 'INLINE %s %s\n' "$size" "$got_sha"; base64 "$target"; ` +
		`else printf 'CHUNKED %s %s\n' "$size" "$got_sha"; fi`

	var outBuf, errBuf bytes.Buffer
	res, execErr := runDaemonExec(ctx, access, daemonExecRequest{
		Machine:        req.Machine,
		Argv:           []string{"sh", "-c", probeScript, arg0, req.RemotePath},
		TimeoutSeconds: execTimeout,
		LocalHost:      req.LocalHost,
		StdoutWriter:   &outBuf,
		StderrWriter:   &errBuf,
	})
	if execErr != nil {
		return verifiedDownloadResult{}, execErr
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

	// Fast path 1: structured `INLINE <size> <sha256>\n<base64>`
	if strings.HasPrefix(headerLine, "INLINE ") {
		fields := strings.Fields(headerLine)
		if len(fields) != 3 {
			return verifiedDownloadResult{}, clierror.New("SW_CP_DOWNLOAD_FAILED", "malformed inline download header from guest")
		}
		wantSize, parseErr := strconv.ParseInt(fields[1], 10, 64)
		wantSHA := strings.ToLower(fields[2])
		if parseErr != nil || wantSize < 0 || !isHexSHA256(wantSHA) {
			return verifiedDownloadResult{}, clierror.New("SW_CP_DOWNLOAD_FAILED", "invalid inline download metadata from guest")
		}
		decoded, decErr := io.ReadAll(base64.NewDecoder(base64.StdEncoding, strings.NewReader(remainder)))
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

	// Chunked path: `CHUNKED <size> <sha256>`
	if !strings.HasPrefix(headerLine, "CHUNKED ") {
		return verifiedDownloadResult{}, clierror.New("SW_CP_DOWNLOAD_FAILED", fmt.Sprintf("unexpected guest download header: %q", headerLine))
	}
	fields := strings.Fields(headerLine)
	if len(fields) != 3 {
		return verifiedDownloadResult{}, clierror.New("SW_CP_DOWNLOAD_FAILED", "malformed chunked download header from guest")
	}
	totalBytes, parseErr := strconv.ParseInt(fields[1], 10, 64)
	wantSHA := strings.ToLower(fields[2])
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
			Chunks:  0,
			Route:   "exec-ranges",
		}, nil
	}

	return downloadChunkedRanges(ctx, access, req, resolvedMachine, totalBytes, wantSHA, chunkSize, execTimeout, arg0)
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
		resumedBytes int64
		keepStaging  = req.Resume
	)

	if req.Resume {
		stagePath, metaPath = downloadResumePaths(req.LocalPath, wantSHA)
		if linfo, lerr := os.Lstat(stagePath); lerr == nil && !linfo.Mode().IsRegular() {
			return verifiedDownloadResult{}, clierror.New("SW_TRANSFER_PATH_UNSAFE", fmt.Sprintf("refusing non-regular staging path %q", stagePath))
		}
		if linfo, lerr := os.Lstat(metaPath); lerr == nil && !linfo.Mode().IsRegular() {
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
				return verifiedDownloadResult{}, clierror.New("SW_CP_WRITE_FAILED", fmt.Sprintf("cannot create staging file %q", stagePath)).WithCause(openErr)
			}
			if err := f.Truncate(totalBytes); err != nil {
				_ = f.Close()
				_ = os.Remove(stagePath)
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
			_ = saveDownloadResumeMeta(metaPath, meta)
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
	}()

	minChunk := fsReadMinChunkBytes
	if minChunk <= 0 {
		minChunk = 16 * 1024
	}
	readChunkScript := `set -e; ` + guestTargetPrefix(req.ExpandRelativeHome) +
		`if [ ! -f "$target" ]; then echo "file not found: $target" >&2; exit 2; fi; ` +
		`dd if="$target" bs="$2" skip="$3" count=1 2>/dev/null | base64`

	// Outer loop allows adaptive chunk-size halving if a provider hits SW_BROKER_BODY_LIMIT.
	for {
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
			mu            sync.Mutex
			firstErr      error
			sawBodyLimit  bool
			nextTaskIdx   atomic.Int64
			wg            sync.WaitGroup
			roundCtx, end = context.WithCancel(ctx)
		)

		recordErr := func(err error, bodyLimit bool) {
			mu.Lock()
			if bodyLimit {
				sawBodyLimit = true
			}
			if firstErr == nil {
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
						var cOut, cErr bytes.Buffer
						cRes, cExecErr := runDaemonExec(roundCtx, access, daemonExecRequest{
							Machine: resolvedMachine,
							Argv: []string{
								"sh", "-c", readChunkScript, arg0,
								req.RemotePath,
								strconv.FormatInt(chunkSize, 10),
								strconv.FormatInt(task.index, 10),
							},
							TimeoutSeconds: execTimeout,
							LocalHost:      req.LocalHost,
							StdoutWriter:   &cOut,
							StderrWriter:   &cErr,
						})
						if cExecErr != nil {
							if isBrokerBodyLimitError(cExecErr) {
								recordErr(cExecErr, true)
								return
							}
							lastErr = cExecErr
							if !isRetryableDownloadChunkError(cExecErr) {
								break
							}
							continue
						}
						if cRes.Status != 0 {
							errText := strings.TrimSpace(cErr.String() + cRes.Stderr)
							lastErr = clierror.New("SW_CP_DOWNLOAD_FAILED",
								fmt.Sprintf("chunk %d read failed (exit %d): %s", task.index, cRes.Status, errText))
							if cRes.Status == 2 {
								break
							}
							continue
						}
						rawB64 := cOut.String()
						if rawB64 == "" {
							rawB64 = cRes.Stdout
						}
						decoded, decErr := io.ReadAll(base64.NewDecoder(base64.StdEncoding, strings.NewReader(rawB64)))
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
							recordErr(clierror.New("SW_CP_WRITE_FAILED", fmt.Sprintf("cannot write chunk %d to staging file", task.index)).WithCause(writeErr), false)
							return
						}
						chunkSHA := sha256HexBytes(decoded)
						mu.Lock()
						meta.Chunks[strconv.FormatInt(task.index, 10)] = chunkSHA
						if metaPath != "" {
							_ = saveDownloadResumeMeta(metaPath, meta)
						}
						mu.Unlock()
						succeeded = true
						break
					}
					if !succeeded {
						recordErr(lastErr, false)
						return
					}
				}
			}()
		}
		wg.Wait()
		end()

		if firstErr == nil {
			break
		}
		if sawBodyLimit && chunkSize > minChunk {
			nextChunkSize := max(chunkSize/2, minChunk)
			if nextChunkSize < chunkSize {
				// Re-key already-written disk bytes under the smaller chunk geometry by hashing
				// only completely written sub-chunks from the previous chunkSize.
				prevChunks := meta.Chunks
				rebuilt := make(map[string]string)
				buf := make([]byte, nextChunkSize)
				ratio := chunkSize / nextChunkSize
				if ratio >= 1 && chunkSize%nextChunkSize == 0 {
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
							}
						}
					}
				}
				chunkSize = nextChunkSize
				meta.ChunkBytes = chunkSize
				meta.Chunks = rebuilt
				if metaPath != "" {
					_ = saveDownloadResumeMeta(metaPath, meta)
				}
				continue
			}
		}
		if keepStaging && metaPath != "" {
			_ = stageFile.Sync()
			_ = saveDownloadResumeMeta(metaPath, meta)
		}
		return verifiedDownloadResult{}, firstErr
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
	if err := atomicfile.Publish(stagePath, req.LocalPath, 0o644); err != nil {
		return verifiedDownloadResult{}, clierror.New("SW_CP_WRITE_FAILED", fmt.Sprintf("cannot publish %q", req.LocalPath)).WithCause(err)
	}
	committed = true
	if metaPath != "" {
		_ = os.Remove(metaPath)
	}

	totalChunks := int((totalBytes + chunkSize - 1) / chunkSize)
	return verifiedDownloadResult{
		Machine:      resolvedMachine,
		Bytes:        verifiedBytes,
		ResumedBytes: resumedBytes,
		SHA256:       gotSHA,
		Chunks:       totalChunks,
		Route:        "exec-ranges",
	}, nil
}
