package cli

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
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
	partPath, metaPath := downloadResumePaths(largeLocal, largeSHA)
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
		if len(argv) >= 6 && strings.Contains(argv[2].(string), `dd if="$target"`) {
			bs, _ := strconv.ParseInt(argv[5].(string), 10, 64)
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
			if code == 0 && len(argv) >= 7 && argv[6].(string) == "0" {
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
}
