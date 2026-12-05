package cli

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
)

// fsWriteChunkBytes bounds a single streamed machine.exec.v1 upload payload.
// Payloads larger than this threshold are uploaded in sequential chunks into a
// unique staging file and atomically renamed only after byte-count and SHA-256
// verification pass on the guest.
var fsWriteChunkBytes = 512 * 1024

const (
	// guestUploadMismatchExitCode is returned by guest upload scripts when the
	// staged file's byte count or SHA-256 digest does not match the host payload.
	guestUploadMismatchExitCode = 65

	// guestSHA256Snippet computes the lowercase hex SHA-256 of "$tmp" into $got_sha
	// using sha256sum, falling back to shasum -a 256 or python3 on minimal/BSD guests.
	guestSHA256Snippet = `if command -v sha256sum >/dev/null 2>&1; then got_sha=$(sha256sum "$tmp" | { read -r h _; printf '%s' "$h"; }); ` +
		`elif command -v shasum >/dev/null 2>&1; then got_sha=$(shasum -a 256 "$tmp" | { read -r h _; printf '%s' "$h"; }); ` +
		`elif command -v python3 >/dev/null 2>&1; then got_sha=$(python3 -c 'import hashlib,sys; h=hashlib.sha256(); f=open(sys.argv[1],"rb"); [h.update(b) for b in iter(lambda:f.read(65536),b"")]; f.close(); print(h.hexdigest())' "$tmp"); ` +
		`else echo "sha256 verifier unavailable (need sha256sum, shasum, or python3)" >&2; exit 66; fi`
)

type verifiedUploadRequest struct {
	Machine            string
	Dir                string
	LocalHost          string
	TargetPath         string
	ExpandRelativeHome bool
	Mkdir              bool
	Mode               string
	Data               []byte
	TimeoutSeconds     int
	Arg0               string
	FailCode           string
	MismatchCode       string
}

type verifiedUploadResult struct {
	Machine string
	Bytes   int
	SHA256  string
	Chunks  int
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

func guestTargetPrefix(expandRelativeHome bool) string {
	if expandRelativeHome {
		return `target="$1"; case "$target" in /*) ;; *) target="$HOME/$target" ;; esac; `
	}
	return `target="$1"; `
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
	if status == guestUploadMismatchExitCode || strings.Contains(lower, "mismatch") {
		code = req.MismatchCode
	}
	return clierror.New(code, msg).WithExitCode(exitCode)
}

// uploadVerifiedFileViaDaemonExec writes req.Data to req.TargetPath on req.Machine
// via machine.exec.v1 with guest-side byte-count and SHA-256 verification before
// atomic rename. Payloads exceeding fsWriteChunkBytes are transparently split into
// sequential chunks into a unique staging file and cleaned up on any failure.
func uploadVerifiedFileViaDaemonExec(ctx context.Context, access daemonAccess, req verifiedUploadRequest) (verifiedUploadResult, error) {
	expectedBytes := len(req.Data)
	expectedSHA := sha256HexBytes(req.Data)
	nonce := randomUploadNonce()
	mkdirFlag := "0"
	if req.Mkdir {
		mkdirFlag = "1"
	}
	arg0 := cmpOr(req.Arg0, "forge-fs-write")
	targetPrefix := guestTargetPrefix(req.ExpandRelativeHome)

	chunkSize := fsWriteChunkBytes
	if chunkSize <= 0 {
		chunkSize = 512 * 1024
	}

	if expectedBytes <= chunkSize {
		encoded := base64.StdEncoding.EncodeToString(req.Data)
		script := `set -e; ` + targetPrefix +
			`[ "$2" = 1 ] && mkdir -p "$(dirname "$target")"; ` +
			`tmp="$target.sw.tmp.$6"; trap 'rm -f "$tmp"' EXIT; ` +
			`base64 -d > "$tmp"; ` +
			`got_bytes=$(wc -c < "$tmp" | tr -d '[:space:]'); ` +
			`if [ "$got_bytes" != "$4" ]; then echo "byte count mismatch for $target: got $got_bytes want $4" >&2; exit 65; fi; ` +
			guestSHA256Snippet + `; ` +
			`if [ "$got_sha" != "$5" ]; then echo "sha256 mismatch for $target: got $got_sha want $5" >&2; exit 65; fi; ` +
			`[ -n "$3" ] && chmod "$3" "$tmp"; ` +
			`mv -f "$tmp" "$target"; trap - EXIT`

		execReq := daemonExecRequest{
			Machine:        req.Machine,
			Argv:           []string{"sh", "-c", script, arg0, req.TargetPath, mkdirFlag, req.Mode, strconv.Itoa(expectedBytes), expectedSHA, nonce},
			Dir:            req.Dir,
			TimeoutSeconds: req.TimeoutSeconds,
			LocalHost:      req.LocalHost,
		}
		if len(encoded) > maxInlineIntentPayload {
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
			return verifiedUploadResult{}, classifyUploadError(req, res.Status, res.Stderr)
		}
		return verifiedUploadResult{
			Machine: res.Machine,
			Bytes:   expectedBytes,
			SHA256:  expectedSHA,
			Chunks:  1,
		}, nil
	}

	// Multi-chunk sequential upload into a single unique staging file.
	resolvedMachine := req.Machine
	cleanupStaging := func() {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cleanScript := `set -e; ` + targetPrefix + `rm -f "$target.sw.tmp.$2"`
		_, _ = runDaemonExec(cleanCtx, access, daemonExecRequest{
			Machine:        resolvedMachine,
			Argv:           []string{"sh", "-c", cleanScript, arg0, req.TargetPath, nonce},
			Dir:            req.Dir,
			TimeoutSeconds: 10,
			LocalHost:      req.LocalHost,
		})
	}

	chunks := 0
	for offset := 0; offset < expectedBytes; offset += chunkSize {
		end := min(offset+chunkSize, expectedBytes)
		chunk := req.Data[offset:end]
		encodedChunk := base64.StdEncoding.EncodeToString(chunk)
		cumBytes := strconv.Itoa(end)

		var argv []string
		if offset == 0 {
			chunk0Script := `set -e; ` + targetPrefix +
				`[ "$2" = 1 ] && mkdir -p "$(dirname "$target")"; ` +
				`tmp="$target.sw.tmp.$3"; ` +
				`base64 -d > "$tmp"; ` +
				`got_bytes=$(wc -c < "$tmp" | tr -d '[:space:]'); ` +
				`if [ "$got_bytes" != "$4" ]; then rm -f "$tmp"; echo "chunk 0 byte count mismatch for $target: got $got_bytes want $4" >&2; exit 65; fi`
			argv = []string{"sh", "-c", chunk0Script, arg0, req.TargetPath, mkdirFlag, nonce, cumBytes}
		} else {
			chunkNScript := `set -e; ` + targetPrefix +
				`tmp="$target.sw.tmp.$2"; ` +
				`base64 -d >> "$tmp"; ` +
				`got_bytes=$(wc -c < "$tmp" | tr -d '[:space:]'); ` +
				`if [ "$got_bytes" != "$3" ]; then rm -f "$tmp"; echo "chunk byte count mismatch for $target: got $got_bytes want $3" >&2; exit 65; fi`
			argv = []string{"sh", "-c", chunkNScript, arg0, req.TargetPath, nonce, cumBytes}
		}

		execReq := daemonExecRequest{
			Machine:        resolvedMachine,
			Argv:           argv,
			Dir:            req.Dir,
			TimeoutSeconds: req.TimeoutSeconds,
			LocalHost:      req.LocalHost,
		}
		if len(encodedChunk) > maxInlineIntentPayload {
			execReq.Stream = true
			execReq.StdinReader = strings.NewReader(encodedChunk)
		} else {
			execReq.Stdin = encodedChunk
		}

		res, err := runDaemonExec(ctx, access, execReq)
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
		chunks++
	}

	finalizeScript := `set -e; ` + targetPrefix +
		`tmp="$target.sw.tmp.$2"; trap 'rm -f "$tmp"' EXIT; ` +
		`got_bytes=$(wc -c < "$tmp" | tr -d '[:space:]'); ` +
		`if [ "$got_bytes" != "$4" ]; then echo "byte count mismatch for $target: got $got_bytes want $4" >&2; exit 65; fi; ` +
		guestSHA256Snippet + `; ` +
		`if [ "$got_sha" != "$5" ]; then echo "sha256 mismatch for $target: got $got_sha want $5" >&2; exit 65; fi; ` +
		`[ -n "$3" ] && chmod "$3" "$tmp"; ` +
		`mv -f "$tmp" "$target"; trap - EXIT`

	res, err := runDaemonExec(ctx, access, daemonExecRequest{
		Machine:        resolvedMachine,
		Argv:           []string{"sh", "-c", finalizeScript, arg0, req.TargetPath, nonce, req.Mode, strconv.Itoa(expectedBytes), expectedSHA},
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
		Machine: resolvedMachine,
		Bytes:   expectedBytes,
		SHA256:  expectedSHA,
		Chunks:  chunks,
	}, nil
}
