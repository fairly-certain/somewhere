package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
)

func runGuestShellLocally(t *testing.T, guestHome string, args map[string]any) (int, string, string, *contract.ErrorDetail) {
	t.Helper()
	argvAny, _ := args["argv"].([]any)
	argv := make([]string, len(argvAny))
	for i, a := range argvAny {
		argv[i], _ = a.(string)
	}
	if len(argv) == 0 {
		return 1, "", "empty argv", nil
	}
	cmd := exec.Command(argv[0], argv[1:]...) // #nosec G204 -- deterministic test harness executing CLI's own POSIX scripts
	cmd.Env = append(os.Environ(), "HOME="+guestHome, "TMPDIR="+guestHome)
	if stdinB64, ok := args["stdin"].(string); ok && stdinB64 != "" {
		cmd.Stdin = strings.NewReader(stdinB64)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	code := 0
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			code = ee.ExitCode()
		} else {
			return 1, stdout.String(), err.Error(), nil
		}
	}
	return code, stdout.String(), stderr.String(), nil
}

func makeDeterministicBytes(n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = byte((i*31 + i/257 + 7) & 0xff)
	}
	return out
}

func TestMachineCPDownloadChunkedZeroBoundaryAndResume(t *testing.T) {
	origChunk := fsReadChunkBytes
	origMin := fsReadMinChunkBytes
	origConc := fsReadMaxChunkConcurrency
	origDelay := fsReadRetryBaseDelay
	fsReadChunkBytes = 32 * 1024
	fsReadMinChunkBytes = 8 * 1024
	fsReadMaxChunkConcurrency = 2
	fsReadRetryBaseDelay = time.Millisecond
	t.Cleanup(func() {
		fsReadChunkBytes = origChunk
		fsReadMinChunkBytes = origMin
		fsReadMaxChunkConcurrency = origConc
		fsReadRetryBaseDelay = origDelay
	})

	guestHome := t.TempDir()
	localDir := t.TempDir()

	// 1. 0-byte file
	emptyRemote := filepath.Join(guestHome, "empty.bin")
	if err := os.WriteFile(emptyRemote, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	f := startExecFakeDaemon(t)
	f.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
		return runGuestShellLocally(t, guestHome, args)
	}
	emptyLocal := filepath.Join(localDir, "empty.bin")
	if _, _, err := f.run("", "machine", "cp", "9054:empty.bin", emptyLocal); err != nil {
		t.Fatalf("0-byte download failed: %v", err)
	}
	gotEmpty, err := os.ReadFile(emptyLocal)
	if err != nil || len(gotEmpty) != 0 {
		t.Fatalf("empty file len=%d err=%v", len(gotEmpty), err)
	}

	// 2. Exact chunk-size boundary (32 KiB -> inline 1 chunk)
	exactData := makeDeterministicBytes(32 * 1024)
	if err := os.WriteFile(filepath.Join(guestHome, "exact.bin"), exactData, 0o644); err != nil {
		t.Fatal(err)
	}
	exactLocal := filepath.Join(localDir, "exact.bin")
	out, _, err := f.run("", "machine", "cp", "9054:exact.bin", exactLocal, "-o", "json")
	if err != nil {
		t.Fatalf("exact-boundary download failed: %v", err)
	}
	var exactRes machineCPResult
	if err := json.Unmarshal([]byte(out), &exactRes); err != nil {
		t.Fatalf("decode exact json: %v (%s)", err, out)
	}
	if exactRes.Chunks != 1 || exactRes.Route != "exec-inline" {
		t.Fatalf("expected 1 inline chunk, got %+v", exactRes)
	}
	if got, _ := os.ReadFile(exactLocal); !bytes.Equal(got, exactData) {
		t.Fatalf("exact boundary bytes mismatch")
	}

	// 3. Multi-chunk download with mid-transfer disconnect + --resume (250 KiB = 8 chunks)
	largeData := makeDeterministicBytes(250 * 1024)
	largeSHA := sha256HexBytes(largeData)
	if err := os.WriteFile(filepath.Join(guestHome, "big.bin"), largeData, 0o644); err != nil {
		t.Fatal(err)
	}
	largeLocal := filepath.Join(localDir, "big.bin")
	// Pre-populate destination to verify interrupted transfer never corrupts existing file.
	existingSentinel := []byte("ORIGINAL_DEST_CONTENT")
	if err := os.WriteFile(largeLocal, existingSentinel, 0o644); err != nil {
		t.Fatal(err)
	}

	var chunkCalls atomic.Int32
	var mu sync.Mutex
	failAfter3 := true
	f.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
		argv, _ := args["argv"].([]any)
		isChunkRead := len(argv) >= 3 && strings.Contains(argv[2].(string), `dd if="$target"`)
		if isChunkRead {
			n := chunkCalls.Add(1)
			mu.Lock()
			shouldFail := failAfter3 && n > 3
			mu.Unlock()
			if shouldFail {
				reason := "SW_PROVIDER_FAILED"
				return 0, "", "", &contract.ErrorDetail{
					Code:    "failed",
					Reason:  &reason,
					Message: "simulated disconnect mid-download",
				}
			}
		}
		return runGuestShellLocally(t, guestHome, args)
	}

	// First attempt with --resume fails after 3 chunks and leaves existing destination intact.
	if _, _, err := f.run("", "machine", "cp", "--resume", "9054:big.bin", largeLocal); err == nil {
		t.Fatalf("expected simulated mid-transfer disconnect to fail")
	}
	if got, _ := os.ReadFile(largeLocal); !bytes.Equal(got, existingSentinel) {
		t.Fatalf("existing destination corrupted after failed transfer: %q", got)
	}
	partPath, metaPath, _ := downloadResumePaths(largeLocal, largeSHA)
	if _, err := os.Stat(partPath); err != nil {
		t.Fatalf("expected resume staging file %s to be retained: %v", partPath, err)
	}
	if _, err := os.Stat(metaPath); err != nil {
		t.Fatalf("expected resume sidecar %s to be retained: %v", metaPath, err)
	}

	// Second attempt with --resume fetches ONLY the missing chunks and completes cleanly.
	chunkCalls.Store(0)
	mu.Lock()
	failAfter3 = false
	mu.Unlock()
	out, _, err = f.run("", "machine", "cp", "--resume", "9054:big.bin", largeLocal, "-o", "json")
	if err != nil {
		t.Fatalf("resumed download failed: %v", err)
	}
	var resumedRes machineCPResult
	if err := json.Unmarshal([]byte(out), &resumedRes); err != nil {
		t.Fatalf("decode resumed json: %v (%s)", err, out)
	}
	if resumedRes.Bytes != int64(len(largeData)) || resumedRes.SHA256 != largeSHA {
		t.Fatalf("unexpected resumed result: %+v", resumedRes)
	}
	if resumedRes.ResumedBytes < 32*1024 {
		t.Fatalf("expected resumed_bytes >= 32 KiB, got %d", resumedRes.ResumedBytes)
	}
	if gotCalls := chunkCalls.Load(); gotCalls >= 8 {
		t.Fatalf("expected resume to skip already-verified chunks (<8 calls), made %d calls", gotCalls)
	}
	if got, _ := os.ReadFile(largeLocal); !bytes.Equal(got, largeData) {
		t.Fatalf("resumed file bytes mismatch")
	}
	if _, err := os.Stat(partPath); !os.IsNotExist(err) {
		t.Fatalf("expected staging file cleaned up after commit")
	}
	if _, err := os.Stat(metaPath); !os.IsNotExist(err) {
		t.Fatalf("expected resume sidecar cleaned up after commit")
	}
}

func TestMachineCPDownloadAdaptiveHalvingOnBrokerBodyLimitAndSourceDrift(t *testing.T) {
	origChunk := fsReadChunkBytes
	origMin := fsReadMinChunkBytes
	origConc := fsReadMaxChunkConcurrency
	origDelay := fsReadRetryBaseDelay
	fsReadChunkBytes = 64 * 1024
	fsReadMinChunkBytes = 16 * 1024
	fsReadMaxChunkConcurrency = 1
	fsReadRetryBaseDelay = time.Millisecond
	t.Cleanup(func() {
		fsReadChunkBytes = origChunk
		fsReadMinChunkBytes = origMin
		fsReadMaxChunkConcurrency = origConc
		fsReadRetryBaseDelay = origDelay
	})

	guestHome := t.TempDir()
	localDir := t.TempDir()
	payload := make([]byte, 150*1024)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	wantSHA := sha256HexBytes(payload)
	if err := os.WriteFile(filepath.Join(guestHome, "adapt.bin"), payload, 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Refuse any chunk read > 32 KiB with SW_BROKER_BODY_LIMIT; verify halving recovers.
	f := startExecFakeDaemon(t)
	var sawBodyLimit atomic.Bool
	f.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
		argv, _ := args["argv"].([]any)
		if len(argv) >= 8 && strings.Contains(argv[2].(string), `dd if="$target"`) {
			bs, _ := strconv.ParseInt(argv[7].(string), 10, 64)
			if bs > 32*1024 {
				sawBodyLimit.Store(true)
				reason := "SW_BROKER_BODY_LIMIT"
				return 0, "", "", &contract.ErrorDetail{
					Code:    "failed",
					Reason:  &reason,
					Message: "exec: the answer's body exceeded the 49152-byte limit",
				}
			}
		}
		return runGuestShellLocally(t, guestHome, args)
	}
	dst := filepath.Join(localDir, "adapt.bin")
	out, _, err := f.run("", "machine", "cp", "9054:adapt.bin", dst, "-o", "json")
	if err != nil {
		t.Fatalf("adaptive halving download failed: %v", err)
	}
	if !sawBodyLimit.Load() {
		t.Fatalf("expected SW_BROKER_BODY_LIMIT to be triggered before halving")
	}
	var res machineCPResult
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if res.SHA256 != wantSHA || res.Bytes != int64(len(payload)) {
		t.Fatalf("unexpected adaptive result: %+v", res)
	}
	if got, _ := os.ReadFile(dst); !bytes.Equal(got, payload) {
		t.Fatalf("adaptive download bytes mismatch")
	}

	// 2. Source modified mid-transfer (preflight SHA disagrees with actual chunk bytes):
	// must reject publication and preserve pre-existing destination.
	driftDst := filepath.Join(localDir, "drift.bin")
	if err := os.WriteFile(driftDst, []byte("KEEP_ME"), 0o644); err != nil {
		t.Fatal(err)
	}
	f2 := startExecFakeDaemon(t)
	f2.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
		argv, _ := args["argv"].([]any)
		if len(argv) >= 3 && strings.Contains(argv[2].(string), `dd if="$target"`) {
			code, stdout, stderr, det := runGuestShellLocally(t, guestHome, args)
			if code == 0 && len(argv) >= 9 && argv[8].(string) == "0" {
				raw, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(stdout))
				if len(raw) > 0 {
					raw[0] ^= 0xff // mutate byte 0 to simulate silent source edit
				}
				return 0, base64.StdEncoding.EncodeToString(raw) + "\n", "", nil
			}
			return code, stdout, stderr, det
		}
		return runGuestShellLocally(t, guestHome, args)
	}
	if _, _, err := f2.run("", "machine", "cp", "9054:adapt.bin", driftDst); err == nil || !strings.Contains(err.Error(), "SW_CP_CHECKSUM_MISMATCH") {
		t.Fatalf("expected SW_CP_CHECKSUM_MISMATCH on drifted source, got %v", err)
	}
	if got, _ := os.ReadFile(driftDst); string(got) != "KEEP_ME" {
		t.Fatalf("destination overwritten despite checksum mismatch: %q", got)
	}
}

// A provider's gateway answered one of 2,600 requests with a 502 and the copy of a 90 MB file
// was lost, because swd reports that as an unknown outcome under SW_DAEMON_FAILED.
func TestTransferRetriesAnUnknownOutcomeButNotARefusal(t *testing.T) {
	lost := errors.New("SW_DAEMON_FAILED: exec under op_01: outcome unknown (<html><title>502 Bad Gateway</title></html>); its reconcile read resolves it")
	if !isRetryableTransferError(lost) {
		t.Fatal("a chunk whose answer was lost must be sent again")
	}
	gone := errors.New("SW_PROVIDER_TARGET_ABSENT: the earlier outcome unknown (x) was resolved: no such machine")
	if isRetryableTransferError(gone) {
		t.Fatal("a machine that is gone must not be retried")
	}
}

// Every chunk is an exec, and an exec costs a remote provider a third of a second before its
// first byte, so the number of them is most of what a copy costs.
func TestMachineCPMovesTensOfMegabytesInFewExecs(t *testing.T) {
	guestHome := t.TempDir()
	localDir := t.TempDir()
	data := makeDeterministicBytes(6_600_000)
	srcPath := filepath.Join(localDir, "src.bin")
	if err := os.WriteFile(srcPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	f := runGuestShellFake(t, guestHome, nil, nil)
	if _, _, err := f.run("", "machine", "cp", srcPath, "9054:big.bin"); err != nil {
		t.Fatal(err)
	}
	if got := len(f.sent); got != 5 { // four chunks and the commit
		t.Fatalf("upload took %d execs, want 5", got)
	}
	dstPath := filepath.Join(localDir, "dst.bin")
	if _, _, err := f.run("", "machine", "cp", "9054:big.bin", dstPath); err != nil {
		t.Fatal(err)
	}
	if got := len(f.sent) - 5; got != 5 { // the probe and four ranges
		t.Fatalf("download took %d execs, want 5", got)
	}
	got, err := os.ReadFile(dstPath)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("round trip changed the file: len=%d err=%v", len(got), err)
	}
}

// InstaBox returns the first 1 MiB of a command's output, marks it truncated and reports success.
// A 2 MiB range is 2.8 MB of base64, so the copy has to ask for less and not fail its checksum.
func TestMachineCPDownloadShrinksChunksForAProviderThatTruncatesOutput(t *testing.T) {
	guestHome := t.TempDir()
	localDir := t.TempDir()
	const outputCap = 1 << 20
	for name, size := range map[string]int{"one-exec.bin": 1_500_000, "ranges.bin": 5_000_000} {
		t.Run(name, func(t *testing.T) {
			data := makeIncompressiblePayload(size)
			if err := os.WriteFile(filepath.Join(guestHome, name), data, 0o600); err != nil {
				t.Fatal(err)
			}
			f := startExecFakeDaemon(t)
			cuts := 0
			f.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
				code, stdout, stderr, failed := runGuestShellLocally(t, guestHome, args)
				f.execTruncated = len(stdout) > outputCap
				if f.execTruncated {
					cuts++
					stdout = stdout[:outputCap]
				}
				return code, stdout, stderr, failed
			}
			dst := filepath.Join(localDir, name)
			if _, _, err := f.run("", "machine", "cp", "9054:"+name, dst); err != nil {
				t.Fatal(err)
			}
			if got, err := os.ReadFile(dst); err != nil || !bytes.Equal(got, data) {
				t.Fatalf("download changed the file: len=%d err=%v", len(got), err)
			}
			if cuts == 0 {
				t.Fatal("no answer was cut, so this test proves nothing")
			}
		})
	}
}

// wrapBase64Lines re-encodes s with 76-character MIME line wraps like bare `base64`.
func wrapBase64Lines(s string) string {
	stripped := strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, s)
	var b strings.Builder
	for i := 0; i < len(stripped); i += 76 {
		end := min(i+76, len(stripped))
		b.WriteString(stripped[i:end])
		b.WriteByte('\n')
	}
	return b.String()
}

// Bare `base64` wraps lines at 76 chars (+1.3% newlines). A provider that truncates inside that
// wrap margin still sends more bytes than StdEncoding.EncodedLen(rawSize), so the download must
// decode first and fall back / halve chunks instead of treating the cut answer as whole.
func TestMachineCPDownloadTruncatedWrappedBase64FallsBackAndHalves(t *testing.T) {
	origChunk := fsReadChunkBytes
	origMin := fsReadMinChunkBytes
	origConc := fsReadMaxChunkConcurrency
	origDelay := fsReadRetryBaseDelay
	fsReadChunkBytes = 64 * 1024
	fsReadMinChunkBytes = 16 * 1024
	fsReadMaxChunkConcurrency = 1
	fsReadRetryBaseDelay = time.Millisecond
	t.Cleanup(func() {
		fsReadChunkBytes = origChunk
		fsReadMinChunkBytes = origMin
		fsReadMaxChunkConcurrency = origConc
		fsReadRetryBaseDelay = origDelay
	})

	outputCap := base64.StdEncoding.EncodedLen(int(fsReadChunkBytes)) + 500
	guestHome := t.TempDir()
	localDir := t.TempDir()

	t.Run("inline", func(t *testing.T) {
		data := makeDeterministicBytes(64 * 1024)
		if err := os.WriteFile(filepath.Join(guestHome, "wrapped-inline.bin"), data, 0o600); err != nil {
			t.Fatal(err)
		}
		f := startExecFakeDaemon(t)
		cuts := 0
		f.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
			code, stdout, stderr, failed := runGuestShellLocally(t, guestHome, args)
			f.execTruncated = false
			if hdr, rem, ok := strings.Cut(stdout, "\n"); ok && strings.HasPrefix(hdr, "INLINE ") {
				wrapped := wrapBase64Lines(rem)
				if len(wrapped) > outputCap {
					f.execTruncated = true
					cuts++
					stdout = hdr + "\n" + wrapped[:outputCap]
				}
			}
			return code, stdout, stderr, failed
		}
		dst := filepath.Join(localDir, "wrapped-inline.bin")
		if _, _, err := f.run("", "machine", "cp", "9054:wrapped-inline.bin", dst); err != nil {
			t.Fatalf("inline download failed on wrapped truncation: %v", err)
		}
		if got, err := os.ReadFile(dst); err != nil || !bytes.Equal(got, data) {
			t.Fatalf("downloaded bytes mismatch: len=%d err=%v", len(got), err)
		}
		if cuts == 0 {
			t.Fatal("expected inline wrapped output to be truncated inside newline margin")
		}
	})

	t.Run("ranges", func(t *testing.T) {
		data := makeDeterministicBytes(150 * 1024)
		if err := os.WriteFile(filepath.Join(guestHome, "wrapped-ranges.bin"), data, 0o600); err != nil {
			t.Fatal(err)
		}
		f := startExecFakeDaemon(t)
		cuts := 0
		f.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
			code, stdout, stderr, failed := runGuestShellLocally(t, guestHome, args)
			f.execTruncated = false
			argv, _ := args["argv"].([]any)
			isChunkRead := len(argv) >= 3 && strings.Contains(argv[2].(string), `dd if="$target"`)
			if isChunkRead {
				wrapped := wrapBase64Lines(stdout)
				if len(wrapped) > outputCap {
					f.execTruncated = true
					cuts++
					stdout = wrapped[:outputCap]
				} else {
					stdout = wrapped
				}
			}
			return code, stdout, stderr, failed
		}
		dst := filepath.Join(localDir, "wrapped-ranges.bin")
		if _, _, err := f.run("", "machine", "cp", "9054:wrapped-ranges.bin", dst); err != nil {
			t.Fatalf("chunked download failed on wrapped truncation: %v", err)
		}
		if got, err := os.ReadFile(dst); err != nil || !bytes.Equal(got, data) {
			t.Fatalf("downloaded bytes mismatch: len=%d err=%v", len(got), err)
		}
		if cuts == 0 {
			t.Fatal("expected chunked wrapped output to be truncated inside newline margin")
		}
	})
}

// swd marks a result cut when it kept only part of the output for it, though all of it was
// streamed here. Nothing is missing then, so nothing is asked for again.
func TestMachineCPDownloadTakesAWholeAnswerMarkedTruncated(t *testing.T) {
	guestHome, localDir := t.TempDir(), t.TempDir()
	for name, want := range map[string]struct{ size, calls int }{"one-exec.bin": {1_500_000, 1}, "ranges.bin": {5_000_000, 4}} {
		data := makeDeterministicBytes(want.size)
		if err := os.WriteFile(filepath.Join(guestHome, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
		f := startExecFakeDaemon(t)
		f.execTruncated = true
		f.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
			return runGuestShellLocally(t, guestHome, args)
		}
		dst := filepath.Join(localDir, name)
		if _, _, err := f.run("", "machine", "cp", "9054:"+name, dst); err != nil {
			t.Fatal(err)
		}
		if got, err := os.ReadFile(dst); err != nil || !bytes.Equal(got, data) {
			t.Errorf("%s: %d bytes, err=%v", name, len(got), err)
		}
		if len(f.sent) != want.calls {
			t.Errorf("%s: %d calls, want %d", name, len(f.sent), want.calls)
		}
	}
}

func TestMachineCPDiskBackedLargeUpload(t *testing.T) {
	origChunk := fsWriteChunkBytes
	origConc := fsWriteMaxChunkConcurrency
	fsWriteChunkBytes = 32 * 1024
	fsWriteMaxChunkConcurrency = 2
	t.Cleanup(func() {
		fsWriteChunkBytes = origChunk
		fsWriteMaxChunkConcurrency = origConc
	})

	guestHome := t.TempDir()
	localDir := t.TempDir()
	data := makeDeterministicBytes(140 * 1024)
	sum := sha256.Sum256(data)
	wantSHA := hex.EncodeToString(sum[:])

	srcPath := filepath.Join(localDir, "upload.bin")
	if err := os.WriteFile(srcPath, data, 0o755); err != nil {
		t.Fatal(err)
	}

	f := runGuestShellFake(t, guestHome, nil, nil)

	out, _, err := f.run("", "machine", "cp", srcPath, "9054:uploaded.bin", "-o", "json")
	if err != nil {
		t.Fatalf("disk-backed large upload failed: %v", err)
	}
	var res machineCPResult
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("decode upload json: %v (%s)", err, out)
	}
	if res.Chunks != 5 || res.Bytes != int64(len(data)) || res.SHA256 != wantSHA {
		t.Fatalf("unexpected upload result: %+v", res)
	}
	got, err := os.ReadFile(filepath.Join(guestHome, "uploaded.bin"))
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("guest uploaded file mismatch: len=%d err=%v", len(got), err)
	}

	// Directory destination must be refused with SW_TRANSFER_PATH_UNSAFE instead of moving into it.
	existingDir := filepath.Join(guestHome, "existing-dir")
	if err := os.MkdirAll(existingDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.run("", "machine", "cp", srcPath, "9054:existing-dir"); err == nil || !strings.Contains(err.Error(), "SW_TRANSFER_PATH_UNSAFE") {
		t.Fatalf("expected SW_TRANSFER_PATH_UNSAFE for directory target, got %v", err)
	}
	entries, _ := os.ReadDir(existingDir)
	if len(entries) != 0 {
		t.Fatalf("directory target was modified: %+v", entries)
	}
}

func TestMachineCPDownloadHardeningRegressions(t *testing.T) {
	origChunk := fsReadChunkBytes
	origMin := fsReadMinChunkBytes
	origConc := fsReadMaxChunkConcurrency
	origDelay := fsReadRetryBaseDelay
	fsReadChunkBytes = 64 * 1024
	fsReadMinChunkBytes = 16 * 1024
	fsReadMaxChunkConcurrency = 1
	fsReadRetryBaseDelay = time.Millisecond
	t.Cleanup(func() {
		fsReadChunkBytes = origChunk
		fsReadMinChunkBytes = origMin
		fsReadMaxChunkConcurrency = origConc
		fsReadRetryBaseDelay = origDelay
	})

	guestHome := t.TempDir()
	localDir := t.TempDir()

	// 1. Concurrent --resume contention: holding the per-transfer lock rejects a second writer.
	zeros := make([]byte, 128*1024)
	zerosSHA := sha256HexBytes(zeros)
	if err := os.WriteFile(filepath.Join(guestHome, "zeros.bin"), zeros, 0o644); err != nil {
		t.Fatal(err)
	}
	lockedDst := filepath.Join(localDir, "zeros.bin")
	_, _, lockPath := downloadResumePaths(lockedDst, zerosSHA)
	release, err := tryAcquireDownloadLock(lockPath)
	if err != nil {
		t.Fatalf("acquire test lock: %v", err)
	}
	fLock := startExecFakeDaemon(t)
	fLock.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
		return runGuestShellLocally(t, guestHome, args)
	}
	if _, _, err := fLock.run("", "machine", "cp", "--resume", "9054:zeros.bin", lockedDst); err == nil || !strings.Contains(err.Error(), "SW_TRANSFER_CONFLICT") {
		release()
		t.Fatalf("expected SW_TRANSFER_CONFLICT on concurrent resume, got %v", err)
	}
	release()

	// 2. Context cancellation on an all-zero file must NEVER publish the preallocated staging file.
	cancelDst := filepath.Join(localDir, "cancelled-zeros.bin")
	cancelCtx, cancel := context.WithCancel(t.Context())
	fCancel := startExecFakeDaemon(t)
	fCancel.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
		argv, _ := args["argv"].([]any)
		if len(argv) >= 3 && strings.Contains(argv[2].(string), `dd if="$target"`) {
			cancel()
			return 0, "", "", nil
		}
		return runGuestShellLocally(t, guestHome, args)
	}
	_, dlErr := downloadVerifiedFileViaDaemonExec(cancelCtx, newDaemonAccess(fCancel.socket, t.TempDir(), io.Discard), verifiedDownloadRequest{
		Machine:            "9054",
		RemotePath:         "zeros.bin",
		LocalPath:          cancelDst,
		ExpandRelativeHome: true,
		Resume:             false,
		TimeoutSeconds:     30,
	})
	if !errors.Is(dlErr, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", dlErr)
	}
	if _, statErr := os.Stat(cancelDst); !os.IsNotExist(statErr) {
		t.Fatalf("cancelled download must not publish destination file")
	}

	// 3. Inline preflight exceeding a smaller broker cap falls back to metadata-only probe + chunked ranges.
	smallData := makeDeterministicBytes(48 * 1024)
	smallSHA := sha256HexBytes(smallData)
	if err := os.WriteFile(filepath.Join(guestHome, "inline-over-limit.bin"), smallData, 0o644); err != nil {
		t.Fatal(err)
	}
	fInline := startExecFakeDaemon(t)
	var inlineBlocked atomic.Bool
	fInline.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
		argv, _ := args["argv"].([]any)
		if len(argv) >= 3 && strings.Contains(argv[2].(string), "INLINE") {
			inlineBlocked.Store(true)
			reason := "SW_BROKER_BODY_LIMIT"
			return 0, "", "", &contract.ErrorDetail{
				Code:    "failed",
				Reason:  &reason,
				Message: "exec: the answer's body exceeded the 32768-byte limit",
			}
		}
		return runGuestShellLocally(t, guestHome, args)
	}
	inlineDst := filepath.Join(localDir, "inline-over-limit.bin")
	out, _, err := fInline.run("", "machine", "cp", "9054:inline-over-limit.bin", inlineDst, "-o", "json")
	if err != nil {
		t.Fatalf("inline-over-limit recovery failed: %v", err)
	}
	if !inlineBlocked.Load() {
		t.Fatalf("expected inline preflight to hit SW_BROKER_BODY_LIMIT")
	}
	var inlineRes machineCPResult
	if err := json.Unmarshal([]byte(out), &inlineRes); err != nil {
		t.Fatalf("decode inline recovery json: %v", err)
	}
	if inlineRes.Route != "exec-ranges" || inlineRes.SHA256 != smallSHA {
		t.Fatalf("unexpected inline recovery result: %+v", inlineRes)
	}
	if got, _ := os.ReadFile(inlineDst); !bytes.Equal(got, smallData) {
		t.Fatalf("inline recovery bytes mismatch")
	}

	// 4. Permanent error (e.g. SW_APPROVAL_REQUIRED) must NOT retry.
	fPerm := startExecFakeDaemon(t)
	var permCalls atomic.Int32
	fPerm.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
		argv, _ := args["argv"].([]any)
		if len(argv) >= 3 && strings.Contains(argv[2].(string), `dd if="$target"`) {
			permCalls.Add(1)
			reason := "SW_APPROVAL_REQUIRED"
			return 0, "", "", &contract.ErrorDetail{
				Code:    "refused",
				Reason:  &reason,
				Message: "approval required",
			}
		}
		return runGuestShellLocally(t, guestHome, args)
	}
	permDst := filepath.Join(localDir, "perm.bin")
	if _, _, err := fPerm.run("", "machine", "cp", "9054:zeros.bin", permDst); err == nil {
		t.Fatalf("expected permanent error to fail")
	}
	if got := permCalls.Load(); got != 1 {
		t.Fatalf("permanent error must not retry, expected 1 chunk call got %d", got)
	}

	// 5. Non-divisible halving (24 KiB -> 16 KiB floor) resets resumed_bytes to 0 instead of overstating.
	fsReadChunkBytes = 24 * 1024
	fsReadMinChunkBytes = 16 * 1024
	nonDivData := makeDeterministicBytes(60 * 1024)
	nonDivSHA := sha256HexBytes(nonDivData)
	if err := os.WriteFile(filepath.Join(guestHome, "nondiv.bin"), nonDivData, 0o644); err != nil {
		t.Fatal(err)
	}
	nonDivDst := filepath.Join(localDir, "nondiv.bin")
	partP, metaP, _ := downloadResumePaths(nonDivDst, nonDivSHA)
	// Seed a valid resumed chunk 0 at 24 KiB.
	if err := os.WriteFile(partP, append(append([]byte{}, nonDivData[:24*1024]...), make([]byte, len(nonDivData)-24*1024)...), 0o600); err != nil {
		t.Fatal(err)
	}
	seedMeta := &downloadResumeMetadata{
		Version:        1,
		TotalBytes:     int64(len(nonDivData)),
		ChunkBytes:     24 * 1024,
		ExpectedSHA256: nonDivSHA,
		Chunks:         map[string]string{"0": sha256HexBytes(nonDivData[:24*1024])},
	}
	if err := saveDownloadResumeMeta(metaP, seedMeta); err != nil {
		t.Fatal(err)
	}
	fNonDiv := startExecFakeDaemon(t)
	fNonDiv.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
		argv, _ := args["argv"].([]any)
		if len(argv) >= 8 && strings.Contains(argv[2].(string), `dd if="$target"`) {
			bs, _ := strconv.ParseInt(argv[7].(string), 10, 64)
			if bs > 16*1024 {
				reason := "SW_BROKER_BODY_LIMIT"
				return 0, "", "", &contract.ErrorDetail{
					Code:    "failed",
					Reason:  &reason,
					Message: "exec: the answer's body exceeded the 24576-byte limit",
				}
			}
		}
		return runGuestShellLocally(t, guestHome, args)
	}
	out, _, err = fNonDiv.run("", "machine", "cp", "--resume", "9054:nondiv.bin", nonDivDst, "-o", "json")
	if err != nil {
		t.Fatalf("non-divisible halving download failed: %v", err)
	}
	var nonDivRes machineCPResult
	if err := json.Unmarshal([]byte(out), &nonDivRes); err != nil {
		t.Fatalf("decode non-divisible json: %v", err)
	}
	if nonDivRes.ResumedBytes != 0 {
		t.Fatalf("expected resumed_bytes == 0 after non-divisible re-plan, got %d", nonDivRes.ResumedBytes)
	}
	if got, _ := os.ReadFile(nonDivDst); !bytes.Equal(got, nonDivData) {
		t.Fatalf("non-divisible download bytes mismatch")
	}
}

func TestMachineCPDownloadInlineGzipAndTruncatedFallback(t *testing.T) {
	if _, err := exec.LookPath("gzip"); err != nil {
		t.Skip("gzip not available in test environment")
	}
	guestHome := t.TempDir()
	localDir := t.TempDir()
	// 256 KiB of repetitive text (>64 KiB threshold) compresses dramatically under gzip -1.
	payload := []byte(strings.Repeat(`{"event":"transfer","status":"ok","msg":"compressible inline download payload"}`+"\n", 3200))
	wantSHA := sha256HexBytes(payload)
	if err := os.WriteFile(filepath.Join(guestHome, "logs.jsonl"), payload, 0o644); err != nil {
		t.Fatal(err)
	}

	t.Run("compressible file uses INLINE_GZ and verifies raw digest", func(t *testing.T) {
		f := startExecFakeDaemon(t)
		var sawInlineGZ bool
		var wireLen int
		f.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
			code, stdout, stderr, failed := runGuestShellLocally(t, guestHome, args)
			if strings.HasPrefix(stdout, "INLINE_GZ ") {
				sawInlineGZ = true
				wireLen = len(stdout)
			}
			return code, stdout, stderr, failed
		}
		dst := filepath.Join(localDir, "logs.jsonl")
		out, _, err := f.run("", "machine", "cp", "9054:logs.jsonl", dst, "-o", "json")
		if err != nil {
			t.Fatalf("INLINE_GZ download failed: %v", err)
		}
		if !sawInlineGZ {
			t.Fatal("expected probe script to emit INLINE_GZ for compressible >64 KiB file")
		}
		if wireLen >= base64.StdEncoding.EncodedLen(len(payload))/2 {
			t.Fatalf("expected INLINE_GZ wire output (%d) to be much smaller than raw base64 (%d)", wireLen, base64.StdEncoding.EncodedLen(len(payload)))
		}
		var res machineCPResult
		if err := json.Unmarshal([]byte(out), &res); err != nil {
			t.Fatalf("decode json: %v (%s)", err, out)
		}
		if res.Chunks != 1 || res.Route != "exec-inline" || res.Bytes != int64(len(payload)) || res.SHA256 != wantSHA {
			t.Fatalf("unexpected INLINE_GZ result: %+v", res)
		}
		if got, err := os.ReadFile(dst); err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("decompressed bytes mismatch: err=%v len=%d", err, len(got))
		}
	})

	t.Run("truncated INLINE_GZ falls back cleanly to chunked ranges", func(t *testing.T) {
		origChunk := fsReadChunkBytes
		origMin := fsReadMinChunkBytes
		fsReadChunkBytes = 512 * 1024
		fsReadMinChunkBytes = 32 * 1024
		t.Cleanup(func() {
			fsReadChunkBytes = origChunk
			fsReadMinChunkBytes = origMin
		})
		f := startExecFakeDaemon(t)
		var truncatedProbe bool
		f.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
			code, stdout, stderr, failed := runGuestShellLocally(t, guestHome, args)
			f.execTruncated = false
			if hdr, rem, ok := strings.Cut(stdout, "\n"); ok && strings.HasPrefix(hdr, "INLINE_GZ ") && len(rem) > 64 {
				truncatedProbe = true
				f.execTruncated = true
				stdout = hdr + "\n" + rem[:64]
			}
			return code, stdout, stderr, failed
		}
		dst := filepath.Join(localDir, "logs-trunc.jsonl")
		out, _, err := f.run("", "machine", "cp", "9054:logs.jsonl", dst, "-o", "json")
		if err != nil {
			t.Fatalf("truncated INLINE_GZ fallback failed: %v", err)
		}
		if !truncatedProbe {
			t.Fatal("expected INLINE_GZ response to be truncated")
		}
		var res machineCPResult
		if err := json.Unmarshal([]byte(out), &res); err != nil {
			t.Fatalf("decode json: %v (%s)", err, out)
		}
		if res.Route != "exec-ranges" || res.Bytes != int64(len(payload)) || res.SHA256 != wantSHA {
			t.Fatalf("unexpected fallback result: %+v", res)
		}
		if got, err := os.ReadFile(dst); err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("fallback bytes mismatch: err=%v len=%d", err, len(got))
		}
	})
}
