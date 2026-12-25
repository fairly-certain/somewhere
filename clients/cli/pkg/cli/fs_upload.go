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

// fsWriteMinChunkBytes is the floor when an upload halves its chunks because the way to the
// guest refuses or cannot carry one that large.
var fsWriteMinChunkBytes = 64 * 1024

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
	InitialChunkBytes  int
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
// single-shot inline/compressed upload path; larger files are read with ReadAt a chunk
// at a time by uploadPayload.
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

	return uploadPayload(ctx, access, req, uploadSource{
		wire: f, wireBytes: totalBytes64,
		bytes: totalBytes64, sha256: expectedSHA,
	})
}

// uploadVerifiedFileViaDaemonExec writes req.Data to req.TargetPath on req.Machine
// via machine.exec.v1 with guest-side byte-count and SHA-256 verification before
// atomic rename. Compressible payloads are transparently gzip-compressed (falling
// back cleanly to raw transfer if the guest lacks gzip), and payloads exceeding
// fsWriteChunkBytes are staged concurrently up to fsWriteMaxChunkConcurrency into
// per-chunk temp files and cleaned up on any failure.
func uploadVerifiedFileViaDaemonExec(ctx context.Context, access daemonAccess, req verifiedUploadRequest) (verifiedUploadResult, error) {
	src := uploadSource{bytes: int64(len(req.Data)), sha256: sha256HexBytes(req.Data)}
	if wireData, compressed := maybeCompressUploadPayload(req.Data); compressed {
		packed := src
		packed.wire, packed.wireBytes, packed.compressed = bytes.NewReader(wireData), int64(len(wireData)), true
		res, err := uploadPayload(ctx, access, req, packed)
		if err == nil {
			return res, nil
		}
		if !errors.Is(err, errGuestGzipUnavailable) {
			return verifiedUploadResult{}, err
		}
	}
	src.wire, src.wireBytes = bytes.NewReader(req.Data), int64(len(req.Data))
	return uploadPayload(ctx, access, req, src)
}

// uploadSource is what one upload sends and what the guest file must end up as.
type uploadSource struct {
	// wire holds the bytes sent, gzip-compressed when compressed is set.
	wire       io.ReaderAt
	wireBytes  int64
	compressed bool
	// bytes and sha256 describe the finished file.
	bytes  int64
	sha256 string
}

func (s uploadSource) result(machine string, chunks int) verifiedUploadResult {
	return verifiedUploadResult{
		Machine:    machine,
		Bytes:      int(s.bytes),
		WireBytes:  int(s.wireBytes),
		Compressed: s.compressed,
		SHA256:     s.sha256,
		Chunks:     chunks,
	}
}

func shellFlag(set bool) string {
	if set {
		return "1"
	}
	return "0"
}

// uploadPayload sends src in one exec when it fits a chunk and in chunks otherwise. A chunk the
// way to the guest cannot carry is not lost: the upload starts over with chunks half as large.
func uploadPayload(ctx context.Context, access daemonAccess, req verifiedUploadRequest, src uploadSource) (verifiedUploadResult, error) {
	chunkSize := int64(fsWriteChunkBytes)
	if req.InitialChunkBytes > 0 {
		chunkSize = int64(req.InitialChunkBytes)
	}
	if chunkSize <= 0 {
		chunkSize = 2 * 1024 * 1024
	}
	for {
		send := uploadInChunks
		if src.wireBytes <= chunkSize {
			send = uploadInOneExec
		}
		res, err := send(ctx, access, req, src, chunkSize)
		var tooLarge *uploadChunkTooLargeError
		if !errors.As(err, &tooLarge) {
			return res, err
		}
		sent := min(chunkSize, src.wireBytes)
		if sent <= int64(fsWriteMinChunkBytes) || ctx.Err() != nil {
			return verifiedUploadResult{}, tooLarge.cause
		}
		chunkSize = max(sent/2, int64(fsWriteMinChunkBytes))
	}
}

// uploadChunkTooLargeError marks a chunk that was refused for its size, or that timed out twice.
type uploadChunkTooLargeError struct{ cause error }

func (e *uploadChunkTooLargeError) Error() string { return e.cause.Error() }
func (e *uploadChunkTooLargeError) Unwrap() error { return e.cause }

func isUploadTooLargeError(err error) bool {
	if isBrokerBodyLimitError(err) {
		return true
	}
	lower := strings.ToLower(err.Error())
	for _, refusal := range []string{"sw_request_body_limit", "http 413", "payload too large", "entity too large"} {
		if strings.Contains(lower, refusal) {
			return true
		}
	}
	return false
}

// runUploadExec runs one step of an upload, again when its answer was lost or the provider was
// busy. A step must therefore be safe to run twice, also beside an earlier try that still runs.
// build makes the request afresh for each try. A command that ran is not repeated for its exit
// status, except when it says the bytes arrived damaged and resend is set.
//
// Each try runs under ctx to its end. stop only keeps a further one from starting.
func runUploadExec(ctx, stop context.Context, access daemonAccess, resend bool, build func() daemonExecRequest) (daemonExecResult, error) {
	var (
		res      daemonExecResult
		err      error
		timeouts int
	)
	for attempt := 0; ; attempt++ {
		if attempt > 0 {
			if sleepContext(stop, fsReadRetryBaseDelay<<min(attempt-1, 4)) != nil {
				return res, cmpErr(err, stop.Err())
			}
		}
		res, err = runDaemonExec(ctx, access, build())
		if err == nil && (!resend || res.Status != guestUploadMismatchExitCode) {
			return res, nil
		}
		if err != nil {
			if isUploadTooLargeError(err) {
				return res, &uploadChunkTooLargeError{cause: err}
			}
			if !isRetryableTransferError(err) {
				return res, err
			}
			if strings.Contains(err.Error(), "SW_PROVIDER_TIMEOUT") {
				if timeouts++; resend && timeouts == 2 {
					return res, &uploadChunkTooLargeError{cause: err}
				}
			}
		}
		if attempt >= fsReadMaxChunkRetries {
			return res, err
		}
	}
}

// cmpErr is the first of the two errors that is set.
func cmpErr(first, second error) error {
	if first != nil {
		return first
	}
	return second
}

// withUploadStdin puts encoded on the request's standard input, streamed when it is large or
// must stay out of the journal.
func withUploadStdin(request daemonExecRequest, req verifiedUploadRequest, encoded string) daemonExecRequest {
	if shouldStreamUploadPayload(req, len(encoded)) {
		request.Stream = true
		request.StdinReader = strings.NewReader(encoded)
	} else {
		request.Stdin = encoded
	}
	return request
}

// uploadInOneExec sends src, decodes and checks it in one guest call.
func uploadInOneExec(ctx context.Context, access daemonAccess, req verifiedUploadRequest, src uploadSource, _ int64) (verifiedUploadResult, error) {
	release, err := access.takeTransfer(ctx)
	if err != nil {
		return verifiedUploadResult{}, err
	}
	defer release()
	wireData := make([]byte, src.wireBytes)
	if _, err := io.ReadFull(io.NewSectionReader(src.wire, 0, src.wireBytes), wireData); err != nil {
		return verifiedUploadResult{}, clierror.New("SW_CP_SOURCE_UNREADABLE", "cannot read the source").WithCause(err)
	}
	targetPrefix := guestTargetPrefix(req.ExpandRelativeHome)
	var script string
	if src.compressed {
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

	encoded := base64.StdEncoding.EncodeToString(wireData)
	res, err := runUploadExec(ctx, ctx, access, true, func() daemonExecRequest {
		// Each try has a temp file of its own, since the one before it may still be writing.
		return withUploadStdin(daemonExecRequest{
			Machine: req.Machine,
			Argv: []string{
				"sh", "-c", script, cmpOr(req.Arg0, "forge-fs-write"),
				req.TargetPath, shellFlag(req.Mkdir), req.Mode, strconv.FormatInt(src.bytes, 10), src.sha256, randomUploadNonce(),
			},
			Dir:            req.Dir,
			TimeoutSeconds: req.TimeoutSeconds,
			LocalHost:      req.LocalHost,
		}, req, encoded)
	})
	if err != nil {
		return verifiedUploadResult{}, err
	}
	if res.Status != 0 {
		if src.compressed && res.Status == guestUploadGzipUnavailableExitCode {
			return verifiedUploadResult{}, errGuestGzipUnavailable
		}
		return verifiedUploadResult{}, classifyUploadError(req, res.Status, res.Stderr)
	}
	return src.result(res.Machine, 1), nil
}

// uploadInChunks stages src in the guest as files ${TMPDIR:-/tmp}/.sw-up-<nonce>.p<idx>, several
// at a time, then joins, checks and renames them in one last call.
func uploadInChunks(ctx context.Context, access daemonAccess, req verifiedUploadRequest, src uploadSource, chunkSize int64) (verifiedUploadResult, error) {
	nonce := randomUploadNonce()
	arg0 := cmpOr(req.Arg0, "forge-fs-write")
	targetPrefix := guestTargetPrefix(req.ExpandRelativeHome)
	numChunks := int((src.wireBytes + chunkSize - 1) / chunkSize)
	workers := min(max(fsWriteMaxChunkConcurrency, 1), numChunks)

	var (
		mu              sync.Mutex
		resolvedMachine = req.Machine
		firstErr        error
	)
	machine := func() string {
		mu.Lock()
		defer mu.Unlock()
		return resolvedMachine
	}
	resolved := func(name string) {
		if name != "" {
			mu.Lock()
			resolvedMachine = name
			mu.Unlock()
		}
	}

	cleanupStaging := func() {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cleanScript := `set -e; ` + targetPrefix + `rm -f "$target.sw.tmp.$2".* "${TMPDIR:-/tmp}/.sw-up-$2".p* "${TMPDIR:-/tmp}/.sw-up-$2".t*`
		_, _ = runDaemonExec(cleanCtx, access, daemonExecRequest{
			Machine:        machine(),
			Argv:           []string{"sh", "-c", cleanScript, arg0, req.TargetPath, nonce},
			Dir:            req.Dir,
			TimeoutSeconds: 10,
			LocalHost:      req.LocalHost,
		})
	}

	// The part is written beside its name and renamed, so a try that ends late neither removes
	// nor cuts short what a later try stored.
	stageScript := `set -e; umask 077; ` +
		`[ "$4" = 1 ] && if ! command -v gzip >/dev/null 2>&1; then cat >/dev/null; exit 67; fi; ` +
		`up="${TMPDIR:-/tmp}/.sw-up-$1"; stage="$up.t$2.$$"; trap 'rm -f "$stage"' EXIT; ` +
		`base64 -d > "$stage"; ` +
		`got_bytes=$(wc -c < "$stage" | tr -d '[:space:]'); ` +
		`if [ "$got_bytes" != "$3" ]; then echo "chunk $2 byte count mismatch: got $got_bytes want $3" >&2; exit 65; fi; ` +
		`mv -f "$stage" "$up.p$2"; trap - EXIT`

	// stageCtx stops the workers taking further chunks once one has failed. A chunk already
	// in flight runs to its end under ctx: cutting it off would leave its guest script
	// writing a stage file after the cleanup below has removed the others, and that file
	// would stay behind. The cost is that a failure is reported only once the chunks in
	// flight have ended, which a guest that hangs bounds by the exec timeout and Ctrl-C
	// by cancelling ctx.
	stageCtx, cancelStage := context.WithCancel(ctx)
	defer cancelStage()

	stageChunk := func(idx int) error {
		release, err := access.takeTransfer(stageCtx)
		if err != nil {
			return err
		}
		defer release()
		offset := int64(idx) * chunkSize
		chunk := make([]byte, min(chunkSize, src.wireBytes-offset))
		if n, err := src.wire.ReadAt(chunk, offset); n != len(chunk) {
			return clierror.New("SW_CP_SOURCE_UNREADABLE", fmt.Sprintf("read %d of %d bytes of chunk %d", n, len(chunk), idx)).WithCause(err)
		}
		encoded := base64.StdEncoding.EncodeToString(chunk)
		res, err := runUploadExec(ctx, stageCtx, access, true, func() daemonExecRequest {
			return withUploadStdin(daemonExecRequest{
				Machine: machine(),
				Argv: []string{
					"sh", "-c", stageScript, arg0,
					nonce, strconv.Itoa(idx), strconv.Itoa(len(chunk)), shellFlag(src.compressed),
				},
				Dir:            req.Dir,
				TimeoutSeconds: req.TimeoutSeconds,
				LocalHost:      req.LocalHost,
			}, req, encoded)
		})
		if err != nil {
			return err
		}
		resolved(res.Machine)
		if src.compressed && res.Status == guestUploadGzipUnavailableExitCode {
			return errGuestGzipUnavailable
		}
		if res.Status != 0 {
			return classifyUploadError(req, res.Status, res.Stderr)
		}
		return nil
	}

	var nextIdx atomic.Int64
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for stageCtx.Err() == nil {
				idx := int(nextIdx.Add(1) - 1)
				if idx >= numChunks {
					return
				}
				if err := stageChunk(idx); err != nil {
					mu.Lock()
					firstErr = cmpErr(firstErr, err)
					mu.Unlock()
					cancelStage()
					return
				}
			}
		})
	}
	wg.Wait()

	if err := cmpErr(firstErr, ctx.Err()); err != nil {
		if !isApprovalRequiredError(err) {
			cleanupStaging()
		}
		return verifiedUploadResult{}, err
	}

	finalizeScript := `set -e; ` + targetPrefix +
		`if [ -d "$target" ]; then echo "destination is a directory: $target" >&2; exit 68; fi; ` +
		`[ "$2" = 1 ] && mkdir -p "$(dirname "$target")"; ` +
		`[ -n "$4" ] && umask 077; ` +
		`stage_prefix="${TMPDIR:-/tmp}/.sw-up-$3"; ` +
		`digest() { ` + guestSHA256Snippet + `; }; ` +
		`want_sha="$6"; parts="$7"; ` +
		// A try before this one whose answer was lost may have put the file in place, or do so
		// while this one runs, and take the parts away.
		`placed() { [ -f "$target" ] && ( tmp="$target"; digest; [ "$got_sha" = "$want_sha" ] ); }; ` +
		`mismatch() { if placed; then [ -n "$4" ] && chmod "$4" "$target"; rm -f "$stage_prefix".p*; exit 0; fi; echo "$1" >&2; exit 65; }; ` +
		`join() { i=0; while [ "$i" -lt "$parts" ]; do cat "$stage_prefix.p$i" || return 1; i=$((i+1)); done; }; ` +
		`if [ ! -e "$stage_prefix.p0" ] && placed; then [ -n "$4" ] && chmod "$4" "$target"; exit 0; fi; ` +
		`tmp="$target.sw.tmp.$3.$$"; ` +
		`trap 'rm -f "$tmp"' EXIT; ` +
		`if [ "$8" = 1 ]; then ` +
		`if ! command -v gzip >/dev/null 2>&1; then exit 67; fi; ` +
		`if ! join | gzip -dc > "$tmp"; then mismatch "compressed stream integrity mismatch for $target"; fi; ` +
		`else ` +
		`if ! join > "$tmp"; then mismatch "a chunk of $target is missing: mismatch"; fi; ` +
		`fi; ` +
		`got_bytes=$(wc -c < "$tmp" | tr -d '[:space:]'); ` +
		`if [ "$got_bytes" != "$5" ]; then mismatch "byte count mismatch for $target: got $got_bytes want $5"; fi; ` +
		`digest; ` +
		`if [ "$got_sha" != "$want_sha" ]; then mismatch "sha256 mismatch for $target: got $got_sha want $want_sha"; fi; ` +
		`if [ -d "$target" ]; then echo "destination is a directory: $target" >&2; exit 68; fi; ` +
		`[ -n "$4" ] && chmod "$4" "$tmp"; ` +
		// The parts go last: until the file is in place, a further try needs them.
		`mv -f "$tmp" "$target"; trap - EXIT; rm -f "$stage_prefix".p*`

	res, err := runUploadExec(ctx, ctx, access, false, func() daemonExecRequest {
		return daemonExecRequest{
			Machine: machine(),
			Argv: []string{
				"sh", "-c", finalizeScript, arg0,
				req.TargetPath, shellFlag(req.Mkdir), nonce, req.Mode,
				strconv.FormatInt(src.bytes, 10), src.sha256, strconv.Itoa(numChunks), shellFlag(src.compressed),
			},
			Dir:            req.Dir,
			TimeoutSeconds: req.TimeoutSeconds,
			LocalHost:      req.LocalHost,
		}
	})
	if err != nil {
		if !isApprovalRequiredError(err) {
			cleanupStaging()
		}
		return verifiedUploadResult{}, err
	}
	resolved(res.Machine)
	if res.Status != 0 {
		cleanupStaging()
		if src.compressed && res.Status == guestUploadGzipUnavailableExitCode {
			return verifiedUploadResult{}, errGuestGzipUnavailable
		}
		return verifiedUploadResult{}, classifyUploadError(req, res.Status, res.Stderr)
	}
	return src.result(machine(), numChunks), nil
}
