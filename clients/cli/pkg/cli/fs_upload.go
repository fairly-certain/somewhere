package cli

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
)

// fsWriteChunkBytes bounds a single streamed machine.exec.v1 upload payload.
// Payloads larger than this threshold are uploaded in bounded parallel chunks
// into per-chunk temp files under /tmp and assembled + atomically renamed only
// after byte-count and SHA-256 verification pass on the guest.
//
// Each chunk is one exec, and an exec on a remote provider costs a third of a second before
// its first byte. 2 MiB is 2.8 MB as base64: inside the 5 MB a boat.dev command takes on
// stdin, and small enough to send again.
var fsWriteChunkBytes = 2 * 1024 * 1024

// fsWriteMaxChunkConcurrency bounds concurrent chunk-staging execs per upload.
// A provider's own per-sandbox limit queues any it will not run at once.
var fsWriteMaxChunkConcurrency = 4

// fsWriteGzipMinBytes is the minimum raw payload size before attempting
// transparent gzip compression. Smaller payloads already fit in one small
// single-shot call and stay uncompressed.
var fsWriteGzipMinBytes = 64 * 1024

const (
	// guestUploadMismatchExitCode is returned by guest upload scripts when the
	// staged file's byte count, compressed stream, or SHA-256 digest does not
	// match the host payload.
	guestUploadMismatchExitCode = 65

	// guestUploadGzipUnavailableExitCode is returned by guest upload scripts
	// when transparent gzip decompression was requested but `gzip` is absent in
	// the guest PATH, triggering a clean fallback to raw chunks.
	guestUploadGzipUnavailableExitCode = 67

	// guestUploadTargetIsDirExitCode is returned when the destination path on the
	// guest is an existing directory, preventing `mv` from placing the temp file inside it.
	guestUploadTargetIsDirExitCode = 68

	// fsWriteGzipMaxRatioPercent is the maximum compressed/raw percentage
	// (strictly less than 85%) required to enable transparent gzip transfer.
	fsWriteGzipMaxRatioPercent = 85

	// fsWriteGzipProbeThresholdBytes enables a fast 3-slice compressibility
	// pre-check above this payload size so large random or pre-compressed
	// archives skip full-buffer gzip work in <2 ms.
	fsWriteGzipProbeThresholdBytes = 256 * 1024

	// fsWriteGzipProbeSliceBytes is the size of each sampled slice (start,
	// middle, end) used in the compressibility pre-check.
	fsWriteGzipProbeSliceBytes = 32 * 1024

	// guestSHA256Snippet computes the lowercase hex SHA-256 of "$tmp" into $got_sha
	// using sha256sum, falling back to shasum -a 256 or python3 on minimal/BSD guests.
	guestSHA256Snippet = `if command -v sha256sum >/dev/null 2>&1; then got_sha=$(sha256sum "$tmp" | { read -r h _; printf '%s' "$h"; }); ` +
		`elif command -v shasum >/dev/null 2>&1; then got_sha=$(shasum -a 256 "$tmp" | { read -r h _; printf '%s' "$h"; }); ` +
		`elif command -v python3 >/dev/null 2>&1; then got_sha=$(python3 -c 'import hashlib,sys; h=hashlib.sha256(); f=open(sys.argv[1],"rb"); [h.update(b) for b in iter(lambda:f.read(65536),b"")]; f.close(); print(h.hexdigest())' "$tmp"); ` +
		`else echo "sha256 verifier unavailable (need sha256sum, shasum, or python3)" >&2; exit 66; fi`
)

var errGuestGzipUnavailable = errors.New("guest gzip unavailable")

type verifiedUploadRequest struct {
	Machine            string
	Dir                string
	LocalHost          string
	TargetPath         string
	ExpandRelativeHome bool
	Mkdir              bool
	Mode               string
	ForceStream        bool
	Data               []byte
	DataPath           string
	TimeoutSeconds     int
	Arg0               string
	FailCode           string
	MismatchCode       string
}

type verifiedUploadResult struct {
	Machine    string
	Bytes      int
	WireBytes  int
	Compressed bool
	SHA256     string
	Chunks     int
}

func isSensitiveUploadMode(mode string) bool {
	trimmed := strings.TrimSpace(mode)
	if trimmed == "" {
		return false
	}
	perm, err := strconv.ParseUint(trimmed, 8, 32)
	if err != nil {
		return false
	}
	return (perm & 0o077) == 0
}

func shouldStreamUploadPayload(req verifiedUploadRequest, encodedLen int) bool {
	return req.ForceStream || isSensitiveUploadMode(req.Mode) || encodedLen > maxInlineIntentPayload
}

func sha256HexBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func randomUploadNonce() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err == nil {
		return hex.EncodeToString(b[:])
	}
	return strconv.FormatInt(time.Now().UnixNano(), 16)
}

// guestTargetPrefix is the single shared "~" expansion prelude for guest paths.
// It expands a leading "~" or "~/" to "$HOME" inside the guest shell, and when
// expandRelativeHome is set also anchors any other relative path under "$HOME"
// (machine cp's relative remote paths resolve under the guest home). The path is
// read from positional "$1", never string-interpolated, so paths containing
// spaces, quotes, "$", backticks, newlines, or a leading "-" stay safe.
func guestTargetPrefix(expandRelativeHome bool) string {
	if expandRelativeHome {
		return `target="$1"; case "$target" in "~") target="$HOME" ;; "~/"*) target="$HOME/${target#"~/"}" ;; /*) ;; *) target="$HOME/$target" ;; esac; `
	}
	return `target="$1"; case "$target" in "~") target="$HOME" ;; "~/"*) target="$HOME/${target#"~/"}" ;; esac; `
}

// isGuestTildePath reports whether path is exactly "~" or begins with "~/".
// Only those two forms expand; "~user/..." stays literal.
func isGuestTildePath(path string) bool {
	return path == "~" || strings.HasPrefix(path, "~/")
}

func classifyUploadError(req verifiedUploadRequest, status int, stderr string) error {
	exitCode := status
	if exitCode <= 0 {
		exitCode = 1
	}
	msg := strings.TrimSpace(stderr)
	if msg == "" {
		msg = fmt.Sprintf("cannot write %q (exit %d)", req.TargetPath, exitCode)
	}
	lower := strings.ToLower(msg)
	code := req.FailCode
	if status == guestUploadTargetIsDirExitCode {
		code = "SW_TRANSFER_PATH_UNSAFE"
	} else if status == guestUploadMismatchExitCode || strings.Contains(lower, "mismatch") {
		code = req.MismatchCode
	}
	return clierror.New(code, msg).WithExitCode(exitCode)
}

// maybeCompressUploadPayload transparently gzip-compresses data when it is at
// least fsWriteGzipMinBytes and compresses strictly below
// fsWriteGzipMaxRatioPercent (85%) of its raw size.
func maybeCompressUploadPayload(data []byte) ([]byte, bool) {
	if fsWriteGzipMinBytes <= 0 || len(data) < fsWriteGzipMinBytes {
		return data, false
	}
	if len(data) > fsWriteGzipProbeThresholdBytes && !probeCompressible(data) {
		return data, false
	}
	var buf bytes.Buffer
	zw, err := gzip.NewWriterLevel(&buf, gzip.DefaultCompression)
	if err != nil {
		return data, false
	}
	if _, err := zw.Write(data); err != nil {
		_ = zw.Close()
		return data, false
	}
	if err := zw.Close(); err != nil {
		return data, false
	}
	if buf.Len()*100 < len(data)*fsWriteGzipMaxRatioPercent {
		return buf.Bytes(), true
	}
	return data, false
}

// probeCompressible samples start, middle, and end slices of a large payload at
// BestSpeed so incompressible archives/random data bypass full compression.
func probeCompressible(data []byte) bool {
	n := len(data)
	sliceLen := fsWriteGzipProbeSliceBytes
	if n <= sliceLen*3 {
		return true
	}
	midStart := (n - sliceLen) / 2
	var buf bytes.Buffer
	zw, err := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
	if err != nil {
		return true
	}
	sampleTotal := 0
	for _, s := range [][]byte{
		data[:sliceLen],
		data[midStart : midStart+sliceLen],
		data[n-sliceLen:],
	} {
		if _, err := zw.Write(s); err != nil {
			_ = zw.Close()
			return true
		}
		sampleTotal += len(s)
	}
	if err := zw.Close(); err != nil {
		return true
	}
	return buf.Len()*100 < sampleTotal*95
}

// uploadVerifiedFileFromDiskViaDaemonExec streams a local file directly from disk
// without loading large payloads into memory. Files <= fsWriteChunkBytes reuse the
// single-shot inline/compressed upload path; larger files stream fixed chunks via
// ReadAt with bounded concurrency, per-chunk retry, guest SHA-256 verification, and
// atomic rename.
func uploadVerifiedFileFromDiskViaDaemonExec(ctx context.Context, access daemonAccess, req verifiedUploadRequest) (verifiedUploadResult, error) {
	if req.DataPath == "" {
		return uploadVerifiedFileViaDaemonExec(ctx, access, req)
	}
	f, err := os.Open(req.DataPath) // #nosec G304 -- user-selected local source path
	if err != nil {
		return verifiedUploadResult{}, clierror.New("SW_CP_SOURCE_UNREADABLE", fmt.Sprintf("cannot read %q", req.DataPath)).WithCause(err)
	}
	defer func() { _ = f.Close() }()

	chunkSize := fsWriteChunkBytes
	if chunkSize <= 0 {
		chunkSize = 2 * 1024 * 1024
	}
	// Single-pass bounded read up to chunkSize+1 bytes so small files never require
	// a second unbounded read or suffer a TOCTOU digest drift.
	prefix, err := io.ReadAll(io.LimitReader(f, int64(chunkSize)+1))
	if err != nil {
		return verifiedUploadResult{}, clierror.New("SW_CP_SOURCE_UNREADABLE", fmt.Sprintf("cannot read %q", req.DataPath)).WithCause(err)
	}
	if len(prefix) <= chunkSize {
		memReq := req
		memReq.Data = prefix
		memReq.DataPath = ""
		return uploadVerifiedFileViaDaemonExec(ctx, access, memReq)
	}
	h := sha256.New()
	_, _ = h.Write(prefix)
	restBytes, err := io.Copy(h, f)
	if err != nil {
		return verifiedUploadResult{}, clierror.New("SW_CP_SOURCE_UNREADABLE", fmt.Sprintf("cannot hash %q", req.DataPath)).WithCause(err)
	}
	totalBytes64 := int64(len(prefix)) + restBytes
	expectedSHA := hex.EncodeToString(h.Sum(nil))

	nonce := randomUploadNonce()
	mkdirFlag := "0"
	if req.Mkdir {
		mkdirFlag = "1"
	}
	arg0 := cmpOr(req.Arg0, "forge-fs-write")
	targetPrefix := guestTargetPrefix(req.ExpandRelativeHome)
	chunkSize64 := int64(chunkSize)
	numChunks := int((totalBytes64 + chunkSize64 - 1) / chunkSize64)
	maxConcurrency := fsWriteMaxChunkConcurrency
	if maxConcurrency <= 0 {
		maxConcurrency = 1
	}
	workers := min(maxConcurrency, numChunks)

	var (
		mu              sync.Mutex
		resolvedMachine = req.Machine
		firstErr        error
	)

	cleanupStaging := func() {
		mu.Lock()
		targetMachine := resolvedMachine
		mu.Unlock()
		cleanCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cleanScript := `set -e; ` + targetPrefix + `rm -f "$target.sw.tmp.$2" "${TMPDIR:-/tmp}/.sw-up-$2".p*`
		_, _ = runDaemonExec(cleanCtx, access, daemonExecRequest{
			Machine:        targetMachine,
			Argv:           []string{"sh", "-c", cleanScript, arg0, req.TargetPath, nonce},
			Dir:            req.Dir,
			TimeoutSeconds: 10,
			LocalHost:      req.LocalHost,
		})
	}

	stageScript := `set -e; umask 077; ` +
		`stage="${TMPDIR:-/tmp}/.sw-up-$1.p$2"; trap 'rm -f "$stage"' EXIT; ` +
		`base64 -d > "$stage"; ` +
		`got_bytes=$(wc -c < "$stage" | tr -d '[:space:]'); ` +
		`if [ "$got_bytes" != "$3" ]; then echo "chunk $2 byte count mismatch: got $got_bytes want $3" >&2; exit 65; fi; ` +
		`trap - EXIT`

	stageCtx, cancelStage := context.WithCancel(ctx)
	defer cancelStage()

	var nextIdx atomic.Int64
	var wg sync.WaitGroup
	recordErr := func(err error) {
		mu.Lock()
		if firstErr == nil {
			firstErr = err
		}
		mu.Unlock()
		cancelStage()
	}

	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, chunkSize)
			for {
				if stageCtx.Err() != nil {
					return
				}
				idx := int(nextIdx.Add(1) - 1)
				if idx >= numChunks {
					return
				}
				offset := int64(idx) * chunkSize64
				wantLen := int(min(chunkSize64, totalBytes64-offset))
				nRead, readErr := f.ReadAt(buf[:wantLen], offset)
				if readErr != nil && !errors.Is(readErr, io.EOF) {
					recordErr(clierror.New("SW_CP_SOURCE_UNREADABLE", fmt.Sprintf("cannot read chunk %d of %q", idx, req.DataPath)).WithCause(readErr))
					return
				}
				if nRead != wantLen {
					recordErr(clierror.New("SW_CP_SOURCE_UNREADABLE", fmt.Sprintf("short read on chunk %d of %q: got %d want %d", idx, req.DataPath, nRead, wantLen)))
					return
				}
				encodedChunk := base64.StdEncoding.EncodeToString(buf[:wantLen])

				maxRetries := fsReadMaxChunkRetries
				if maxRetries < 0 {
					maxRetries = 0
				}
				var lastErr error
				succeeded := false
				for attempt := 0; attempt <= maxRetries; attempt++ {
					if stageCtx.Err() != nil {
						return
					}
					if attempt > 0 {
						delay := fsReadRetryBaseDelay << min(attempt-1, 4)
						timer := time.NewTimer(delay)
						select {
						case <-stageCtx.Done():
							timer.Stop()
							return
						case <-timer.C:
						}
					}

					mu.Lock()
					targetMachine := resolvedMachine
					mu.Unlock()

					execReq := daemonExecRequest{
						Machine: targetMachine,
						Argv: []string{
							"sh", "-c", stageScript, arg0,
							nonce, strconv.Itoa(idx), strconv.Itoa(wantLen),
						},
						Dir:            req.Dir,
						TimeoutSeconds: req.TimeoutSeconds,
						LocalHost:      req.LocalHost,
					}
					if shouldStreamUploadPayload(req, len(encodedChunk)) {
						execReq.Stream = true
						execReq.StdinReader = strings.NewReader(encodedChunk)
					} else {
						execReq.Stdin = encodedChunk
					}

					// Run each already-dispatched chunk under parent ctx (not stageCtx) so an
					// in-flight guest script finishes writing its stage file before cleanupStaging
					// removes it; stageCtx stops workers from starting further chunks.
					res, err := runDaemonExec(ctx, access, execReq)
					if err != nil {
						lastErr = err
						if !isRetryableTransferError(err) {
							break
						}
						continue
					}
					if res.Machine != "" {
						mu.Lock()
						resolvedMachine = res.Machine
						mu.Unlock()
					}
					if res.Status != 0 {
						lastErr = classifyUploadError(req, res.Status, res.Stderr)
						if res.Status != guestUploadMismatchExitCode {
							break
						}
						continue
					}
					succeeded = true
					break
				}
				if !succeeded {
					recordErr(lastErr)
					return
				}
			}
		}()
	}
	wg.Wait()

	if firstErr == nil && ctx.Err() != nil {
		firstErr = ctx.Err()
	}
	if firstErr != nil {
		cleanupStaging()
		return verifiedUploadResult{}, firstErr
	}

	finalizeScript := `set -e; ` + targetPrefix +
		`if [ -d "$target" ]; then echo "destination is a directory: $target" >&2; exit 68; fi; ` +
		`[ "$2" = 1 ] && mkdir -p "$(dirname "$target")"; ` +
		`[ -n "$4" ] && umask 077; ` +
		`stage_prefix="${TMPDIR:-/tmp}/.sw-up-$3"; ` +
		`tmp="$target.sw.tmp.$3"; ` +
		`trap 'rm -f "$tmp" "$stage_prefix".p*' EXIT; ` +
		`{ i=0; while [ "$i" -lt "$7" ]; do cat "$stage_prefix.p$i"; i=$((i+1)); done; } > "$tmp"; ` +
		`rm -f "$stage_prefix".p*; ` +
		`got_bytes=$(wc -c < "$tmp" | tr -d '[:space:]'); ` +
		`if [ "$got_bytes" != "$5" ]; then echo "byte count mismatch for $target: got $got_bytes want $5" >&2; exit 65; fi; ` +
		guestSHA256Snippet + `; ` +
		`if [ "$got_sha" != "$6" ]; then echo "sha256 mismatch for $target: got $got_sha want $6" >&2; exit 65; fi; ` +
		`if [ -d "$target" ]; then echo "destination is a directory: $target" >&2; exit 68; fi; ` +
		`[ -n "$4" ] && chmod "$4" "$tmp"; ` +
		`mv -f "$tmp" "$target"; trap - EXIT`

	res, err := runDaemonExec(ctx, access, daemonExecRequest{
		Machine: resolvedMachine,
		Argv: []string{
			"sh", "-c", finalizeScript, arg0,
			req.TargetPath, mkdirFlag, nonce, req.Mode,
			strconv.FormatInt(totalBytes64, 10), expectedSHA, strconv.Itoa(numChunks),
		},
		Dir:            req.Dir,
		TimeoutSeconds: req.TimeoutSeconds,
		LocalHost:      req.LocalHost,
	})
	if err != nil {
		cleanupStaging()
		return verifiedUploadResult{}, err
	}
	if res.Machine != "" {
		resolvedMachine = res.Machine
	}
	if res.Status != 0 {
		cleanupStaging()
		return verifiedUploadResult{}, classifyUploadError(req, res.Status, res.Stderr)
	}
	return verifiedUploadResult{
		Machine:    resolvedMachine,
		Bytes:      int(totalBytes64),
		WireBytes:  int(totalBytes64),
		Compressed: false,
		SHA256:     expectedSHA,
		Chunks:     numChunks,
	}, nil
}

// uploadVerifiedFileViaDaemonExec writes req.Data to req.TargetPath on req.Machine
// via machine.exec.v1 with guest-side byte-count and SHA-256 verification before
// atomic rename. Compressible payloads are transparently gzip-compressed (falling
// back cleanly to raw transfer if the guest lacks gzip), and payloads exceeding
// fsWriteChunkBytes are staged concurrently up to fsWriteMaxChunkConcurrency into
// per-chunk temp files and cleaned up on any failure.
func uploadVerifiedFileViaDaemonExec(ctx context.Context, access daemonAccess, req verifiedUploadRequest) (verifiedUploadResult, error) {
	expectedBytes := len(req.Data)
	expectedSHA := sha256HexBytes(req.Data)

	if wireData, compressed := maybeCompressUploadPayload(req.Data); compressed {
		res, err := uploadVerifiedPayloadViaDaemonExec(ctx, access, req, wireData, true, expectedBytes, expectedSHA)
		if err == nil {
			return res, nil
		}
		if !errors.Is(err, errGuestGzipUnavailable) {
			return verifiedUploadResult{}, err
		}
	}
	return uploadVerifiedPayloadViaDaemonExec(ctx, access, req, req.Data, false, expectedBytes, expectedSHA)
}

func uploadVerifiedPayloadViaDaemonExec(
	ctx context.Context,
	access daemonAccess,
	req verifiedUploadRequest,
	wireData []byte,
	compressed bool,
	expectedBytes int,
	expectedSHA string,
) (verifiedUploadResult, error) {
	nonce := randomUploadNonce()
	mkdirFlag := "0"
	if req.Mkdir {
		mkdirFlag = "1"
	}
	gzipFlag := "0"
	if compressed {
		gzipFlag = "1"
	}
	arg0 := cmpOr(req.Arg0, "forge-fs-write")
	targetPrefix := guestTargetPrefix(req.ExpandRelativeHome)

	chunkSize := fsWriteChunkBytes
	if chunkSize <= 0 {
		chunkSize = 2 * 1024 * 1024
	}

	if len(wireData) <= chunkSize {
		encoded := base64.StdEncoding.EncodeToString(wireData)
		var script string
		if compressed {
			script = `set -e; ` +
				`if ! command -v gzip >/dev/null 2>&1; then cat >/dev/null; exit 67; fi; ` +
				targetPrefix +
				`if [ -d "$target" ]; then cat >/dev/null; echo "destination is a directory: $target" >&2; exit 68; fi; ` +
				`[ "$2" = 1 ] && mkdir -p "$(dirname "$target")"; ` +
				`[ -n "$3" ] && umask 077; ` +
				`tmp="$target.sw.tmp.$6"; trap 'rm -f "$tmp"' EXIT; ` +
				`if ! base64 -d | gzip -dc > "$tmp"; then echo "compressed stream integrity mismatch for $target" >&2; exit 65; fi; ` +
				`got_bytes=$(wc -c < "$tmp" | tr -d '[:space:]'); ` +
				`if [ "$got_bytes" != "$4" ]; then echo "byte count mismatch for $target: got $got_bytes want $4" >&2; exit 65; fi; ` +
				guestSHA256Snippet + `; ` +
				`if [ "$got_sha" != "$5" ]; then echo "sha256 mismatch for $target: got $got_sha want $5" >&2; exit 65; fi; ` +
				`[ -n "$3" ] && chmod "$3" "$tmp"; ` +
				`mv -f "$tmp" "$target"; trap - EXIT`
		} else {
			script = `set -e; ` + targetPrefix +
				`if [ -d "$target" ]; then cat >/dev/null; echo "destination is a directory: $target" >&2; exit 68; fi; ` +
				`[ "$2" = 1 ] && mkdir -p "$(dirname "$target")"; ` +
				`[ -n "$3" ] && umask 077; ` +
				`tmp="$target.sw.tmp.$6"; trap 'rm -f "$tmp"' EXIT; ` +
				`base64 -d > "$tmp"; ` +
				`got_bytes=$(wc -c < "$tmp" | tr -d '[:space:]'); ` +
				`if [ "$got_bytes" != "$4" ]; then echo "byte count mismatch for $target: got $got_bytes want $4" >&2; exit 65; fi; ` +
				guestSHA256Snippet + `; ` +
				`if [ "$got_sha" != "$5" ]; then echo "sha256 mismatch for $target: got $got_sha want $5" >&2; exit 65; fi; ` +
				`[ -n "$3" ] && chmod "$3" "$tmp"; ` +
				`mv -f "$tmp" "$target"; trap - EXIT`
		}

		execReq := daemonExecRequest{
			Machine:        req.Machine,
			Argv:           []string{"sh", "-c", script, arg0, req.TargetPath, mkdirFlag, req.Mode, strconv.Itoa(expectedBytes), expectedSHA, nonce},
			Dir:            req.Dir,
			TimeoutSeconds: req.TimeoutSeconds,
			LocalHost:      req.LocalHost,
		}
		if shouldStreamUploadPayload(req, len(encoded)) {
			execReq.Stream = true
			execReq.StdinReader = strings.NewReader(encoded)
		} else {
			execReq.Stdin = encoded
		}
		res, err := runDaemonExec(ctx, access, execReq)
		if err != nil {
			return verifiedUploadResult{}, err
		}
		if res.Status != 0 {
			if compressed && res.Status == guestUploadGzipUnavailableExitCode {
				return verifiedUploadResult{}, errGuestGzipUnavailable
			}
			return verifiedUploadResult{}, classifyUploadError(req, res.Status, res.Stderr)
		}
		return verifiedUploadResult{
			Machine:    res.Machine,
			Bytes:      expectedBytes,
			WireBytes:  len(wireData),
			Compressed: compressed,
			SHA256:     expectedSHA,
			Chunks:     1,
		}, nil
	}

	// Multi-chunk bounded parallel staging into ${TMPDIR:-/tmp}/.sw-up-<nonce>.p<idx>,
	// followed by ordered assembly, verification, and atomic rename.
	numChunks := (len(wireData) + chunkSize - 1) / chunkSize
	maxConcurrency := fsWriteMaxChunkConcurrency
	if maxConcurrency <= 0 {
		maxConcurrency = 1
	}
	workers := min(maxConcurrency, numChunks)

	var (
		mu              sync.Mutex
		resolvedMachine = req.Machine
		firstErr        error
	)

	cleanupStaging := func() {
		mu.Lock()
		targetMachine := resolvedMachine
		mu.Unlock()
		cleanCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cleanScript := `set -e; ` + targetPrefix + `rm -f "$target.sw.tmp.$2" "${TMPDIR:-/tmp}/.sw-up-$2".p*`
		_, _ = runDaemonExec(cleanCtx, access, daemonExecRequest{
			Machine:        targetMachine,
			Argv:           []string{"sh", "-c", cleanScript, arg0, req.TargetPath, nonce},
			Dir:            req.Dir,
			TimeoutSeconds: 10,
			LocalHost:      req.LocalHost,
		})
	}

	stageScript := `set -e; umask 077; ` +
		`[ "$4" = 1 ] && if ! command -v gzip >/dev/null 2>&1; then cat >/dev/null; exit 67; fi; ` +
		`stage="${TMPDIR:-/tmp}/.sw-up-$1.p$2"; trap 'rm -f "$stage"' EXIT; ` +
		`base64 -d > "$stage"; ` +
		`got_bytes=$(wc -c < "$stage" | tr -d '[:space:]'); ` +
		`if [ "$got_bytes" != "$3" ]; then echo "chunk $2 byte count mismatch: got $got_bytes want $3" >&2; exit 65; fi; ` +
		`trap - EXIT`

	// stageCtx stops the workers taking further chunks once one has failed. A chunk already
	// in flight runs to its end under ctx: cutting it off would leave its guest script
	// writing a stage file after the cleanup below has removed the others, and that file
	// would stay behind. The cost is that a failure is reported only once the chunks in
	// flight have ended, which a guest that hangs bounds by the exec timeout and Ctrl-C
	// by cancelling ctx.
	stageCtx, cancelStage := context.WithCancel(ctx)
	defer cancelStage()

	var nextIdx atomic.Int64
	var wg sync.WaitGroup
	recordErr := func(err error) {
		mu.Lock()
		if firstErr == nil {
			firstErr = err
		}
		mu.Unlock()
		cancelStage()
	}

	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				if stageCtx.Err() != nil {
					return
				}
				idx := int(nextIdx.Add(1) - 1)
				if idx >= numChunks {
					return
				}
				offset := idx * chunkSize
				end := min(offset+chunkSize, len(wireData))
				chunk := wireData[offset:end]
				encodedChunk := base64.StdEncoding.EncodeToString(chunk)

				mu.Lock()
				targetMachine := resolvedMachine
				mu.Unlock()

				execReq := daemonExecRequest{
					Machine: targetMachine,
					Argv: []string{
						"sh", "-c", stageScript, arg0,
						nonce, strconv.Itoa(idx), strconv.Itoa(len(chunk)), gzipFlag,
					},
					Dir:            req.Dir,
					TimeoutSeconds: req.TimeoutSeconds,
					LocalHost:      req.LocalHost,
				}
				if shouldStreamUploadPayload(req, len(encodedChunk)) {
					execReq.Stream = true
					execReq.StdinReader = strings.NewReader(encodedChunk)
				} else {
					execReq.Stdin = encodedChunk
				}

				// Run each already-dispatched chunk under parent ctx (not stageCtx) so an
				// in-flight guest script finishes writing its stage file before cleanupStaging
				// removes it; stageCtx stops workers from starting further chunks.
				res, err := runDaemonExec(ctx, access, execReq)
				if err != nil {
					recordErr(err)
					return
				}
				if res.Machine != "" {
					mu.Lock()
					resolvedMachine = res.Machine
					mu.Unlock()
				}
				if res.Status != 0 {
					if compressed && res.Status == guestUploadGzipUnavailableExitCode {
						recordErr(errGuestGzipUnavailable)
						return
					}
					recordErr(classifyUploadError(req, res.Status, res.Stderr))
					return
				}
			}
		}()
	}
	wg.Wait()

	if firstErr == nil && ctx.Err() != nil {
		firstErr = ctx.Err()
	}
	if firstErr != nil {
		cleanupStaging()
		return verifiedUploadResult{}, firstErr
	}

	finalizeScript := `set -e; ` + targetPrefix +
		`if [ -d "$target" ]; then echo "destination is a directory: $target" >&2; exit 68; fi; ` +
		`[ "$2" = 1 ] && mkdir -p "$(dirname "$target")"; ` +
		`[ -n "$4" ] && umask 077; ` +
		`stage_prefix="${TMPDIR:-/tmp}/.sw-up-$3"; ` +
		`tmp="$target.sw.tmp.$3"; ` +
		`trap 'rm -f "$tmp" "$stage_prefix".p*' EXIT; ` +
		`if [ "$8" = 1 ]; then ` +
		`if ! command -v gzip >/dev/null 2>&1; then exit 67; fi; ` +
		`if ! { i=0; while [ "$i" -lt "$7" ]; do cat "$stage_prefix.p$i"; i=$((i+1)); done; } | gzip -dc > "$tmp"; then ` +
		`echo "compressed stream integrity mismatch for $target" >&2; exit 65; fi; ` +
		`else ` +
		`{ i=0; while [ "$i" -lt "$7" ]; do cat "$stage_prefix.p$i"; i=$((i+1)); done; } > "$tmp"; ` +
		`fi; ` +
		`rm -f "$stage_prefix".p*; ` +
		`got_bytes=$(wc -c < "$tmp" | tr -d '[:space:]'); ` +
		`if [ "$got_bytes" != "$5" ]; then echo "byte count mismatch for $target: got $got_bytes want $5" >&2; exit 65; fi; ` +
		guestSHA256Snippet + `; ` +
		`if [ "$got_sha" != "$6" ]; then echo "sha256 mismatch for $target: got $got_sha want $6" >&2; exit 65; fi; ` +
		`if [ -d "$target" ]; then echo "destination is a directory: $target" >&2; exit 68; fi; ` +
		`[ -n "$4" ] && chmod "$4" "$tmp"; ` +
		`mv -f "$tmp" "$target"; trap - EXIT`

	res, err := runDaemonExec(ctx, access, daemonExecRequest{
		Machine: resolvedMachine,
		Argv: []string{
			"sh", "-c", finalizeScript, arg0,
			req.TargetPath, mkdirFlag, nonce, req.Mode,
			strconv.Itoa(expectedBytes), expectedSHA, strconv.Itoa(numChunks), gzipFlag,
		},
		Dir:            req.Dir,
		TimeoutSeconds: req.TimeoutSeconds,
		LocalHost:      req.LocalHost,
	})
	if err != nil {
		cleanupStaging()
		return verifiedUploadResult{}, err
	}
	if res.Machine != "" {
		resolvedMachine = res.Machine
	}
	if res.Status != 0 {
		cleanupStaging()
		if compressed && res.Status == guestUploadGzipUnavailableExitCode {
			return verifiedUploadResult{}, errGuestGzipUnavailable
		}
		return verifiedUploadResult{}, classifyUploadError(req, res.Status, res.Stderr)
	}
	return verifiedUploadResult{
		Machine:    resolvedMachine,
		Bytes:      expectedBytes,
		WireBytes:  len(wireData),
		Compressed: compressed,
		SHA256:     expectedSHA,
		Chunks:     numChunks,
	}, nil
}
