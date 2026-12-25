package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
)

type guestShellFakeHooks struct {
	mutateStdin  func(callIdx int, raw []byte) []byte
	beforeExec   func(callIdx int, argv []string)
	inFlight     atomic.Int32
	peakInFlight atomic.Int32
}

// runGuestShellFake wires an execFakeDaemon so every machine.exec.v1 call (inline or
// streamed) executes the real POSIX `sh -c ...` command inside guestHome. It supports
// concurrent streamed ops by resolving each opID to its exact sent intent index.
func runGuestShellFake(t *testing.T, guestHome string, extraEnv []string, mutateStdin func(callIdx int, raw []byte) []byte) *execFakeDaemon {
	t.Helper()
	var hooks *guestShellFakeHooks
	if mutateStdin != nil {
		hooks = &guestShellFakeHooks{mutateStdin: mutateStdin}
	}
	f, _ := runGuestShellFakeWithHooks(t, guestHome, extraEnv, hooks)
	return f
}

func runGuestShellFakeWithHooks(t *testing.T, guestHome string, extraEnv []string, hooks *guestShellFakeHooks) (*execFakeDaemon, *guestShellFakeHooks) {
	t.Helper()
	if hooks == nil {
		hooks = &guestShellFakeHooks{}
	}
	f := startExecFakeDaemon(t)
	execShell := func(args map[string]any, stdinBytes []byte, callIdx int) (int, string, string) {
		cur := hooks.inFlight.Add(1)
		for {
			prev := hooks.peakInFlight.Load()
			if cur <= prev || hooks.peakInFlight.CompareAndSwap(prev, cur) {
				break
			}
		}
		defer hooks.inFlight.Add(-1)

		rawArgv, _ := args["argv"].([]any)
		argv := make([]string, len(rawArgv))
		for i, a := range rawArgv {
			argv[i], _ = a.(string)
		}
		if hooks.beforeExec != nil {
			hooks.beforeExec(callIdx, argv)
		}
		if hooks.mutateStdin != nil && len(stdinBytes) > 0 {
			stdinBytes = hooks.mutateStdin(callIdx, stdinBytes)
		}
		cmd := exec.Command(argv[0], argv[1:]...) // #nosec G204 -- controlled test execution of CLI-generated sh -c upload scripts
		cmd.Dir = guestHome
		cmd.Env = append(os.Environ(), "HOME="+guestHome)
		if len(extraEnv) > 0 {
			cmd.Env = append(cmd.Env, extraEnv...)
		}
		cmd.Stdin = bytes.NewReader(stdinBytes)
		var outBuf, errBuf bytes.Buffer
		cmd.Stdout = &outBuf
		cmd.Stderr = &errBuf
		err := cmd.Run()
		code := 0
		if err != nil {
			var exitErr *exec.ExitError
			if errors.As(err, &exitErr) {
				code = exitErr.ExitCode()
			} else {
				code = 1
			}
		}
		return code, outBuf.String(), errBuf.String()
	}

	f.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
		// Note: f.mu is already held by POST /v1/intents when execHandler runs.
		callIdx := len(f.sent) - 1
		stdinStr, _ := args["stdin"].(string)
		code, stdout, stderr := execShell(args, []byte(stdinStr), callIdx)
		return code, stdout, stderr, nil
	}

	f.termFrames = func(opID string, inputs func() []contract.TerminalInput) []contract.TerminalFrame {
		var raw []byte
		for _, in := range inputs() {
			if in.Kind == contract.TerminalInputKindStdin && in.DataBase64 != nil {
				chunk, _ := base64.StdEncoding.DecodeString(*in.DataBase64)
				raw = append(raw, chunk...)
			}
		}
		f.mu.Lock()
		r, _ := utf8.DecodeLastRuneInString(opID)
		callIdx := int(r-'A') - 1
		if callIdx < 0 || callIdx >= len(f.sent) {
			callIdx = len(f.sent) - 1
		}
		args := f.sent[callIdx].Arguments
		f.mu.Unlock()
		code, stdout, stderr := execShell(args, raw, callIdx)
		var frames []contract.TerminalFrame
		if stdout != "" {
			enc := base64.StdEncoding.EncodeToString([]byte(stdout))
			frames = append(frames, contract.TerminalFrame{Kind: contract.TerminalFrameKindStdout, DataBase64: &enc})
		}
		if stderr != "" {
			enc := base64.StdEncoding.EncodeToString([]byte(stderr))
			frames = append(frames, contract.TerminalFrame{Kind: contract.TerminalFrameKindStderr, DataBase64: &enc})
		}
		frames = append(frames, contract.TerminalFrame{Kind: contract.TerminalFrameKindExit, Status: &code})
		return frames
	}
	return f, hooks
}

func makeBinaryPayload(size int) []byte {
	out := make([]byte, size)
	for i := range out {
		out[i] = byte((i*31 + i/257) & 0xff)
	}
	// Guarantee NUL, 0xff, and CRLF bytes appear across chunk boundaries.
	if size > 16 {
		out[0], out[1], out[2], out[3] = 0x00, 0xff, '\r', '\n'
		out[size-4], out[size-3], out[size-2], out[size-1] = 0xfe, 0x00, '\n', 0x7f
	}
	return out
}

// makeIncompressiblePayload generates deterministic high-entropy bytes via
// SHA-256 counter mode so gzip cannot compress it and multi-chunk raw paths run.
func makeIncompressiblePayload(size int) []byte {
	out := make([]byte, size)
	var counter [8]byte
	for off := 0; off < size; off += sha256.Size {
		binary.LittleEndian.PutUint64(counter[:], uint64(off/sha256.Size))
		sum := sha256.Sum256(counter[:])
		copy(out[off:], sum[:])
	}
	if size > 16 {
		out[0], out[1], out[2], out[3] = 0x00, 0xff, '\r', '\n'
		out[size-4], out[size-3], out[size-2], out[size-1] = 0xfe, 0x00, '\n', 0x7f
	}
	return out
}

func assertNoStagingFiles(t *testing.T, dirs ...string) {
	t.Helper()
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if strings.Contains(e.Name(), ".sw.tmp.") || strings.HasPrefix(e.Name(), ".sw-up-") {
				t.Fatalf("leftover staging temp file found in %s: %s", dir, e.Name())
			}
		}
	}
}

// uploadRetries sets how often a chunk is sent again, without the real pauses between.
func uploadRetries(t *testing.T, retries int) {
	t.Helper()
	oldRetries, oldDelay := fsReadMaxChunkRetries, fsReadRetryBaseDelay
	fsReadMaxChunkRetries, fsReadRetryBaseDelay = retries, time.Millisecond
	t.Cleanup(func() { fsReadMaxChunkRetries, fsReadRetryBaseDelay = oldRetries, oldDelay })
}

// uploadChunks sets the chunk size and its floor. Under 1,800 bytes a chunk goes inline, so a
// test's execHandler sees every call.
func uploadChunks(t *testing.T, size, floor int) {
	t.Helper()
	oldSize, oldFloor := fsWriteChunkBytes, fsWriteMinChunkBytes
	fsWriteChunkBytes, fsWriteMinChunkBytes = size, floor
	t.Cleanup(func() { fsWriteChunkBytes, fsWriteMinChunkBytes = oldSize, oldFloor })
}

func providerFault(reason, message string) *contract.ErrorDetail {
	return &contract.ErrorDetail{Code: contract.ErrorCodeFailed, Reason: &reason, Message: message}
}

// One lost answer of the hundreds a large tree takes must not end the upload, whichever call it
// was and whether or not the guest had done the work.
func TestUploadSurvivesOneLostAnswer(t *testing.T) {
	uploadRetries(t, 3)
	uploadChunks(t, 1024, 256)
	for name, c := range map[string]struct {
		size, calls int
		cp          bool
	}{
		"fs write in one exec":  {900, 1, false},
		"fs write in chunks":    {3000, 4, false},
		"machine cp from disk":  {3000, 4, true},
		"machine cp, one chunk": {900, 1, true},
	} {
		for lost := range c.calls {
			for _, ran := range []bool{true, false} {
				t.Run(fmt.Sprintf("%s/call %d/ran %t", name, lost, ran), func(t *testing.T) {
					guestHome, guestTmp := t.TempDir(), t.TempDir()
					payload := makeIncompressiblePayload(c.size)
					source := filepath.Join(t.TempDir(), "source.bin")
					if err := os.WriteFile(source, payload, 0o644); err != nil {
						t.Fatal(err)
					}
					f := runGuestShellFake(t, guestHome, []string{"TMPDIR=" + guestTmp}, nil)
					guest, calls := f.execHandler, 0
					f.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
						call := calls
						calls++
						if call != lost {
							return guest(args)
						}
						if ran {
							guest(args)
						}
						return 0, "", "", providerFault("SW_DAEMON_FAILED", "exec under op_01: outcome unknown (502 Bad Gateway)")
					}
					args := []string{"fs", "write", "9054", filepath.Join(guestHome, "f.bin"), "--from", source}
					if c.cp {
						args = []string{"machine", "cp", source, "9054:f.bin"}
					}
					if _, _, err := f.run("", args...); err != nil {
						t.Fatal(err)
					}
					if calls != c.calls+1 {
						t.Fatalf("%d calls, want %d and one again", calls, c.calls)
					}
					if got, err := os.ReadFile(filepath.Join(guestHome, "f.bin")); err != nil || !bytes.Equal(got, payload) {
						t.Fatalf("guest file: %d bytes, err=%v", len(got), err)
					}
					assertNoStagingFiles(t, guestHome, guestTmp)
				})
			}
		}
	}
}

// The last call can also be lost while it runs: its parts are joined, and the file is not in
// place yet. The next try needs the parts, unless the first got there after all.
func TestUploadSurvivesALastCallCutOffHalfway(t *testing.T) {
	uploadRetries(t, 3)
	uploadChunks(t, 1024, 256)
	for name, body := range map[string]string{
		"before the file is in place": `: > "$SW_CUT"; exit 1`,
		"after another try placed it": `: > "$SW_CUT"; "$SW_MV" "$@"; rm -f "$TMPDIR"/.sw-up-*.p1; exit 1`,
	} {
		t.Run(name, func(t *testing.T) {
			guestHome, guestTmp := t.TempDir(), t.TempDir()
			mv, err := exec.LookPath("mv")
			if err != nil {
				t.Fatal(err)
			}
			cut := filepath.Join(t.TempDir(), "cut")
			bin := syncToolDir(t, map[string]string{
				"mv": `case "$*" in *.sw.tmp.*) if [ ! -e "$SW_CUT" ]; then ` + body + `; fi ;; esac; exec "$SW_MV" "$@"`,
			})
			f := runGuestShellFake(t, guestHome, []string{"PATH=" + bin, "TMPDIR=" + guestTmp, "SW_CUT=" + cut, "SW_MV=" + mv}, nil)
			guest, lost := f.execHandler, 0
			f.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
				status, stdout, stderr, fault := guest(args)
				if _, err := os.Stat(cut); err == nil && lost == 0 {
					lost++
					return 0, "", "", providerFault("SW_DAEMON_FAILED", "exec under op_01: outcome unknown (502 Bad Gateway)")
				}
				return status, stdout, stderr, fault
			}
			payload := makeIncompressiblePayload(3000)
			source := filepath.Join(t.TempDir(), "source.bin")
			if err := os.WriteFile(source, payload, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, _, err := f.run("", "machine", "cp", source, "9054:f.bin"); err != nil {
				t.Fatal(err)
			}
			if lost != 1 {
				t.Fatal("no last call was cut off, so this test proves nothing")
			}
			if got, err := os.ReadFile(filepath.Join(guestHome, "f.bin")); err != nil || !bytes.Equal(got, payload) {
				t.Fatalf("guest file: %d bytes, err=%v", len(got), err)
			}
			assertNoStagingFiles(t, guestHome, guestTmp)
		})
	}
}

func TestUploadHalvesChunksTheProviderCannotCarry(t *testing.T) {
	uploadRetries(t, 3)
	uploadChunks(t, 1600, 200)
	for name, fault := range map[string]*contract.ErrorDetail{
		"size refusal": providerFault("SW_PROVIDER_FAILED", "exec: upstream answered HTTP 413"),
		"timeout":      providerFault("SW_PROVIDER_TIMEOUT", "command on 9054 timed out"),
	} {
		for _, size := range []int{1500, 5000} {
			for _, carries := range []int{500, 100} {
				t.Run(fmt.Sprintf("%s/%d bytes/%d at once", name, size, carries), func(t *testing.T) {
					guestHome, guestTmp := t.TempDir(), t.TempDir()
					payload := makeIncompressiblePayload(size)
					f := runGuestShellFake(t, guestHome, []string{"TMPDIR=" + guestTmp}, nil)
					guest := f.execHandler
					f.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
						stdin, _ := args["stdin"].(string)
						if base64.StdEncoding.DecodedLen(len(stdin)) > carries+2 {
							return 0, "", "", fault
						}
						return guest(args)
					}
					target := filepath.Join(guestHome, "f.bin")
					_, _, err := f.run(string(payload), "fs", "write", "9054", target)
					assertNoStagingFiles(t, guestHome, guestTmp)
					if carries < fsWriteMinChunkBytes {
						// Below the floor it gives up with what the provider said.
						if errorCode(err) != *fault.Reason {
							t.Fatalf("err=%v", err)
						}
						return
					}
					if got, readErr := os.ReadFile(target); err != nil || readErr != nil || !bytes.Equal(got, payload) {
						t.Fatalf("guest file: %d bytes, err=%v read=%v", len(got), err, readErr)
					}
				})
			}
		}
	}
}

// An SW_APPROVAL_REQUIRED refusal on a chunk or finalize call must leave staged
// .sw-up-<nonce>.p* files intact and must not fire a cleanup exec.
func TestUploadApprovalRequiredLeavesStagingAndSkipsCleanup(t *testing.T) {
	uploadRetries(t, 0)
	uploadChunks(t, 1024, 256)
	origConc := fsWriteMaxChunkConcurrency
	fsWriteMaxChunkConcurrency = 1
	t.Cleanup(func() { fsWriteMaxChunkConcurrency = origConc })

	for name, tc := range map[string]struct {
		holdCall   int
		wantCalls  int
		wantStaged int
	}{
		"chunk":    {holdCall: 1, wantCalls: 2, wantStaged: 1},
		"finalize": {holdCall: 3, wantCalls: 4, wantStaged: 3},
	} {
		t.Run(name, func(t *testing.T) {
			guestHome, guestTmp := t.TempDir(), t.TempDir()
			payload := makeIncompressiblePayload(3000) // 3 chunks + finalize
			f := runGuestShellFake(t, guestHome, []string{"TMPDIR=" + guestTmp}, nil)
			guest := f.execHandler
			calls := 0
			f.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
				call := calls
				calls++
				if call == tc.holdCall {
					return 0, "", "", providerFault("SW_APPROVAL_REQUIRED", "approval required")
				}
				return guest(args)
			}
			_, _, err := f.run(string(payload), "fs", "write", "9054", filepath.Join(guestHome, "held.bin"))
			if !isApprovalRequiredError(err) {
				t.Fatalf("expected SW_APPROVAL_REQUIRED, got %v", err)
			}
			if len(f.sent) != tc.wantCalls {
				t.Fatalf("sent %d calls, want %d (must not run cleanup exec)", len(f.sent), tc.wantCalls)
			}
			for i, sent := range f.sent {
				argv, _ := sent.Arguments["argv"].([]any)
				if len(argv) >= 3 {
					if script, _ := argv[2].(string); strings.Contains(script, `.sw-up-$2".p*`) {
						t.Fatalf("unexpected cleanup exec at call %d", i)
					}
				}
			}
			entries, readErr := os.ReadDir(guestTmp)
			if readErr != nil {
				t.Fatal(readErr)
			}
			staged := 0
			for _, e := range entries {
				if strings.HasPrefix(e.Name(), ".sw-up-") && strings.Contains(e.Name(), ".p") {
					staged++
				}
			}
			if staged != tc.wantStaged {
				t.Fatalf("found %d staged chunk files, want %d left intact", staged, tc.wantStaged)
			}
		})
	}
}

func TestFSWriteChunkedBinaryPayloadReassemblesAndVerifiesSHA256(t *testing.T) {
	guestHome := t.TempDir()
	guestTmp := t.TempDir()
	hostDir := t.TempDir()
	payload := makeIncompressiblePayload(fsWriteChunkBytes*2 + 73*1024 + 19) // > 1 MiB incompressible -> 3 chunks + finalize
	wantSHA := sha256HexBytes(payload)

	localFile := filepath.Join(hostDir, "weights.tar.gz")
	if err := os.WriteFile(localFile, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	guestTarget := filepath.Join(guestHome, "nested", "weights.tar.gz")

	f, hooks := runGuestShellFakeWithHooks(t, guestHome, []string{"TMPDIR=" + guestTmp}, nil)
	stdout, stderr, err := f.run("", "fs", "write", "9054", guestTarget, "--from", localFile, "--mode", "0755", "-o", "json")
	if err != nil {
		t.Fatalf("chunked fs write failed: %v stderr=%q", err, stderr)
	}
	var rec fsWriteRecord
	if err := json.Unmarshal([]byte(stdout), &rec); err != nil {
		t.Fatalf("invalid json output: %v (%q)", err, stdout)
	}
	if !rec.Written || rec.Bytes != len(payload) || rec.SHA256 != wantSHA {
		t.Fatalf("unexpected write record: %+v (want bytes=%d sha=%s)", rec, len(payload), wantSHA)
	}
	// 3 chunk uploads + 1 finalize verification/rename call = 4 machine.exec.v1 calls.
	if len(f.sent) != 4 {
		t.Fatalf("expected 4 machine.exec.v1 calls (3 chunks + finalize), got %d", len(f.sent))
	}
	if peak := hooks.peakInFlight.Load(); peak > int32(fsWriteMaxChunkConcurrency) {
		t.Fatalf("peak concurrent chunk execs = %d, exceeds bound %d", peak, fsWriteMaxChunkConcurrency)
	}

	gotBytes, err := os.ReadFile(guestTarget)
	if err != nil {
		t.Fatalf("guest target missing: %v", err)
	}
	if !bytes.Equal(gotBytes, payload) {
		t.Fatalf("reassembled payload mismatch: got %d bytes (sha %s), want %d bytes (sha %s)",
			len(gotBytes), sha256HexBytes(gotBytes), len(payload), wantSHA)
	}
	info, err := os.Stat(guestTarget)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o755 {
		t.Fatalf("guest mode = %04o, want 0755", info.Mode().Perm())
	}
	assertNoStagingFiles(t, filepath.Dir(guestTarget), guestTmp)
}

func TestFSWriteParallelStagingReachesAndKeepsItsConcurrencyBound(t *testing.T) {
	guestHome := t.TempDir()
	guestTmp := t.TempDir()
	hostDir := t.TempDir()

	oldChunk := fsWriteChunkBytes
	fsWriteChunkBytes = 32 * 1024
	t.Cleanup(func() { fsWriteChunkBytes = oldChunk })

	payload := makeIncompressiblePayload(fsWriteChunkBytes*6 + 4096) // 7 raw chunks + finalize
	wantSHA := sha256HexBytes(payload)
	localFile := filepath.Join(hostDir, "parallel.bin")
	if err := os.WriteFile(localFile, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	guestTarget := filepath.Join(guestHome, "parallel.bin")

	bound := int32(fsWriteMaxChunkConcurrency)
	var arrived atomic.Int32
	release := make(chan struct{})
	barrierCtx, cancelBarrier := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancelBarrier()
	hooks := &guestShellFakeHooks{
		beforeExec: func(_ int, argv []string) {
			if len(argv) >= 3 && strings.Contains(argv[2], ".sw-up-") && !strings.Contains(argv[2], "stage_prefix=") {
				// The first chunks wait for each other, so the peak is the bound and not luck.
				switch n := arrived.Add(1); {
				case n < bound:
					select {
					case <-release:
					case <-barrierCtx.Done():
					}
				case n == bound:
					close(release)
				}
			}
		},
	}
	f, hooks := runGuestShellFakeWithHooks(t, guestHome, []string{"TMPDIR=" + guestTmp}, hooks)
	_, stderr, err := f.run("", "fs", "write", "9054", guestTarget, "--from", localFile)
	if err != nil {
		t.Fatalf("parallel fs write failed: %v stderr=%q", err, stderr)
	}
	if peak := hooks.peakInFlight.Load(); peak != bound {
		t.Fatalf("expected peak concurrency = %d, got %d", bound, peak)
	}
	got, err := os.ReadFile(guestTarget)
	if err != nil || sha256HexBytes(got) != wantSHA || !bytes.Equal(got, payload) {
		t.Fatalf("reassembled parallel payload mismatch: err=%v len=%d", err, len(got))
	}
	assertNoStagingFiles(t, guestHome, guestTmp)
}

func TestFSWriteTransparentGzipCompressionAndFallback(t *testing.T) {
	if _, err := exec.LookPath("gzip"); err != nil {
		t.Skip("gzip not available in test environment")
	}

	t.Run("compressible multi-chunk payload collapses into single gzip call", func(t *testing.T) {
		guestHome := t.TempDir()
		guestTmp := t.TempDir()
		hostDir := t.TempDir()
		// 2 MiB of repetitive JSON text compresses well below 512 KiB -> 1 call.
		payload := []byte(strings.Repeat(`{"service":"somewhere","status":"ok","items":[1,2,3,4,5,6,7,8]}`+"\n", 32768))
		wantSHA := sha256HexBytes(payload)
		localFile := filepath.Join(hostDir, "corpus.jsonl")
		if err := os.WriteFile(localFile, payload, 0o600); err != nil {
			t.Fatal(err)
		}
		guestTarget := filepath.Join(guestHome, "corpus.jsonl")

		f, _ := runGuestShellFakeWithHooks(t, guestHome, []string{"TMPDIR=" + guestTmp}, nil)
		stdout, stderr, err := f.run("", "fs", "write", "9054", guestTarget, "--from", localFile, "-o", "json")
		if err != nil {
			t.Fatalf("compressed fs write failed: %v stderr=%q", err, stderr)
		}
		var rec fsWriteRecord
		if err := json.Unmarshal([]byte(stdout), &rec); err != nil {
			t.Fatalf("invalid json: %v (%q)", err, stdout)
		}
		if rec.Bytes != len(payload) || rec.SHA256 != wantSHA {
			t.Fatalf("unexpected record: %+v", rec)
		}
		if len(f.sent) != 1 {
			t.Fatalf("expected compressible 2 MiB payload to upload in 1 gzip call, got %d calls", len(f.sent))
		}
		got, err := os.ReadFile(guestTarget)
		if err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("decompressed payload mismatch: err=%v gotLen=%d wantLen=%d", err, len(got), len(payload))
		}
		assertNoStagingFiles(t, guestHome, guestTmp)
	})

	t.Run("multi-chunk compressed payload stages in parallel and decompresses cleanly", func(t *testing.T) {
		oldChunk := fsWriteChunkBytes
		fsWriteChunkBytes = 16 * 1024
		t.Cleanup(func() { fsWriteChunkBytes = oldChunk })

		guestHome := t.TempDir()
		guestTmp := t.TempDir()
		hostDir := t.TempDir()
		// Build a ~256 KiB moderately compressible payload (50% unique random blocks + 50% repeated text)
		// so gzip saves >40% but compressed output still spans multiple 16 KiB chunks.
		var buf bytes.Buffer
		rnd := makeIncompressiblePayload(8 * 1024)
		for i := range 8 {
			buf.Write(rnd[i*1024 : (i+1)*1024])
			buf.WriteString(strings.Repeat("export function deskHandler(id: string) { return id.trim(); }\n", 512))
		}
		payload := buf.Bytes()
		wantSHA := sha256HexBytes(payload)
		localFile := filepath.Join(hostDir, "mixed.txt")
		if err := os.WriteFile(localFile, payload, 0o600); err != nil {
			t.Fatal(err)
		}
		guestTarget := filepath.Join(guestHome, "mixed.txt")

		f, _ := runGuestShellFakeWithHooks(t, guestHome, []string{"TMPDIR=" + guestTmp}, nil)
		_, stderr, err := f.run("", "fs", "write", "9054", guestTarget, "--from", localFile)
		if err != nil {
			t.Fatalf("multi-chunk compressed fs write failed: %v stderr=%q", err, stderr)
		}
		rawChunks := (len(payload) + fsWriteChunkBytes - 1) / fsWriteChunkBytes
		if len(f.sent) >= rawChunks {
			t.Fatalf("expected compressed upload to use fewer calls than raw (%d), got %d", rawChunks, len(f.sent))
		}
		got, err := os.ReadFile(guestTarget)
		if err != nil || sha256HexBytes(got) != wantSHA || !bytes.Equal(got, payload) {
			t.Fatalf("multi-chunk decompressed payload mismatch: err=%v len=%d", err, len(got))
		}
		assertNoStagingFiles(t, guestHome, guestTmp)
	})

	t.Run("missing gzip in guest falls back cleanly to raw chunks", func(t *testing.T) {
		// Minimal PATH without gzip.
		binDir := t.TempDir()
		for _, tool := range []string{"sh", "bash", "cat", "base64", "wc", "tr", "mkdir", "dirname", "chmod", "mv", "rm", "sha256sum", "shasum", "python3"} {
			if p, lookErr := exec.LookPath(tool); lookErr == nil {
				_ = os.Symlink(p, filepath.Join(binDir, tool))
			}
		}

		guestHome := t.TempDir()
		guestTmp := t.TempDir()
		hostDir := t.TempDir()
		payload := []byte(strings.Repeat("compressible-line-for-gzip-fallback-test\n", 18000)) // ~738 KiB (> 512 KiB)
		wantSHA := sha256HexBytes(payload)
		localFile := filepath.Join(hostDir, "nogzip.txt")
		if err := os.WriteFile(localFile, payload, 0o600); err != nil {
			t.Fatal(err)
		}
		guestTarget := filepath.Join(guestHome, "nogzip.txt")

		f, _ := runGuestShellFakeWithHooks(t, guestHome, []string{"PATH=" + binDir, "TMPDIR=" + guestTmp}, nil)
		_, stderr, err := f.run("", "fs", "write", "9054", guestTarget, "--from", localFile)
		if err != nil {
			t.Fatalf("gzip fallback fs write failed: %v stderr=%q", err, stderr)
		}
		got, err := os.ReadFile(guestTarget)
		if err != nil || sha256HexBytes(got) != wantSHA || !bytes.Equal(got, payload) {
			t.Fatalf("fallback payload mismatch: err=%v gotLen=%d wantLen=%d", err, len(got), len(payload))
		}
		assertNoStagingFiles(t, guestHome, guestTmp)
	})
}

func TestFSWriteTildeHomeExpansion(t *testing.T) {
	t.Run("fs write expands ~/path to guest HOME instead of literal ./~", func(t *testing.T) {
		guestHome := t.TempDir()
		guestTmp := t.TempDir()
		payload := []byte("tilde-home-expansion-payload\n")

		f, _ := runGuestShellFakeWithHooks(t, guestHome, []string{"TMPDIR=" + guestTmp}, nil)
		_, stderr, err := f.run(string(payload), "fs", "write", "9054", "~/nested/test.bin")
		if err != nil {
			t.Fatalf("fs write ~/nested/test.bin failed: %v stderr=%q", err, stderr)
		}
		got, err := os.ReadFile(filepath.Join(guestHome, "nested", "test.bin"))
		if err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("expected file at $HOME/nested/test.bin, err=%v got=%q", err, string(got))
		}
		if _, statErr := os.Stat(filepath.Join(guestHome, "~")); !os.IsNotExist(statErr) {
			t.Fatalf("must not create literal ./~ directory inside guest cwd; stat err=%v", statErr)
		}
		assertNoStagingFiles(t, filepath.Join(guestHome, "nested"), guestTmp)
	})

	t.Run("multi-chunk fs write and machine cp expand ~/path cleanly", func(t *testing.T) {
		guestHome := t.TempDir()
		guestTmp := t.TempDir()
		hostDir := t.TempDir()
		payload := makeIncompressiblePayload(fsWriteChunkBytes + 64*1024)
		wantSHA := sha256HexBytes(payload)
		localFile := filepath.Join(hostDir, "tilde-big.bin")
		if err := os.WriteFile(localFile, payload, 0o640); err != nil {
			t.Fatal(err)
		}

		f, _ := runGuestShellFakeWithHooks(t, guestHome, []string{"TMPDIR=" + guestTmp}, nil)
		_, stderr, err := f.run("", "fs", "write", "9054", "~/chunked.bin", "--from", localFile)
		if err != nil {
			t.Fatalf("chunked fs write ~/chunked.bin failed: %v stderr=%q", err, stderr)
		}
		got, err := os.ReadFile(filepath.Join(guestHome, "chunked.bin"))
		if err != nil || sha256HexBytes(got) != wantSHA {
			t.Fatalf("expected chunked file at $HOME/chunked.bin, err=%v", err)
		}

		_, stderr, err = f.run("", "machine", "cp", localFile, "9054:~/cp-tilde.bin")
		if err != nil {
			t.Fatalf("machine cp ~/cp-tilde.bin failed: %v stderr=%q", err, stderr)
		}
		gotCP, err := os.ReadFile(filepath.Join(guestHome, "cp-tilde.bin"))
		if err != nil || sha256HexBytes(gotCP) != wantSHA {
			t.Fatalf("expected cp file at $HOME/cp-tilde.bin, err=%v", err)
		}
		if _, statErr := os.Stat(filepath.Join(guestHome, "~")); !os.IsNotExist(statErr) {
			t.Fatalf("must not create literal ./~ directory; stat err=%v", statErr)
		}
		assertNoStagingFiles(t, guestHome, guestTmp)
	})

	t.Run("guestTargetPrefix sh expansion covers ~, ~/sub, spaces, abs, and rel", func(t *testing.T) {
		fakeHome := "/tmp/guest-home-test"
		cases := []struct {
			expandRel bool
			in        string
			want      string
		}{
			{false, "~", fakeHome},
			{false, "~/test.bin", fakeHome + "/test.bin"},
			{false, "~/dir with space/a.bin", fakeHome + "/dir with space/a.bin"},
			{false, "/var/tmp/x.bin", "/var/tmp/x.bin"},
			{false, "rel/path.bin", "rel/path.bin"},
			{false, "~other/file.bin", "~other/file.bin"},
			{true, "~", fakeHome},
			{true, "~/test.bin", fakeHome + "/test.bin"},
			{true, "/var/tmp/x.bin", "/var/tmp/x.bin"},
			{true, "rel/path.bin", fakeHome + "/rel/path.bin"},
		}
		for _, tc := range cases {
			script := guestTargetPrefix(tc.expandRel) + `printf '%s' "$target"`
			cmd := exec.Command("sh", "-c", script, "test", tc.in) // #nosec G204 -- controlled shell unit test
			cmd.Env = append(os.Environ(), "HOME="+fakeHome)
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("sh failed for expandRel=%v in=%q: %v", tc.expandRel, tc.in, err)
			}
			if string(out) != tc.want {
				t.Fatalf("expandRel=%v in=%q -> got %q, want %q", tc.expandRel, tc.in, string(out), tc.want)
			}
		}
	})
}

func TestFSWriteTruncatedOrCorruptedGuestFailsNonZeroAndCleansStaging(t *testing.T) {
	uploadRetries(t, 0) // So a chunk damaged once is not simply sent again.
	t.Run("single-stream truncated payload fails non-zero and leaves destination untouched", func(t *testing.T) {
		guestHome := t.TempDir()
		guestTmp := t.TempDir()
		hostDir := t.TempDir()
		payload := makeBinaryPayload(16 * 1024)
		localFile := filepath.Join(hostDir, "part_237.bin")
		if err := os.WriteFile(localFile, payload, 0o600); err != nil {
			t.Fatal(err)
		}
		guestTarget := filepath.Join(guestHome, "part_237.bin")

		f, _ := runGuestShellFakeWithHooks(t, guestHome, []string{"TMPDIR=" + guestTmp}, &guestShellFakeHooks{
			mutateStdin: func(_ int, raw []byte) []byte {
				// Truncate 4 base64 chars (= 3 decoded bytes) to simulate silent stream drop.
				return raw[:len(raw)-4]
			},
		})
		_, _, err := f.run("", "fs", "write", "9054", guestTarget, "--from", localFile)
		var typed *clierror.Error
		if !errors.As(err, &typed) || typed.Code != "SW_FS_WRITE_CHECKSUM_MISMATCH" || typed.Status == 0 {
			t.Fatalf("expected non-zero SW_FS_WRITE_CHECKSUM_MISMATCH, got err=%v typed=%+v", err, typed)
		}
		if _, statErr := os.Stat(guestTarget); !os.IsNotExist(statErr) {
			t.Fatalf("corrupted upload must not commit destination file; stat err=%v", statErr)
		}
		assertNoStagingFiles(t, guestHome, guestTmp)
	})

	t.Run("multi-chunk bit flip fails finalize sha256 verification and removes staging files", func(t *testing.T) {
		guestHome := t.TempDir()
		guestTmp := t.TempDir()
		hostDir := t.TempDir()
		payload := makeIncompressiblePayload(fsWriteChunkBytes + 128*1024) // 2 chunks + finalize
		localFile := filepath.Join(hostDir, "dataset.tar.gz")
		if err := os.WriteFile(localFile, payload, 0o600); err != nil {
			t.Fatal(err)
		}
		guestTarget := filepath.Join(guestHome, "dataset.tar.gz")

		f, _ := runGuestShellFakeWithHooks(t, guestHome, []string{"TMPDIR=" + guestTmp}, &guestShellFakeHooks{
			mutateStdin: func(callIdx int, raw []byte) []byte {
				if callIdx != 1 {
					return raw
				}
				// Decode chunk 1, flip one bit (preserving exact byte length), re-encode.
				dec, err := base64.StdEncoding.DecodeString(string(raw))
				if err != nil || len(dec) == 0 {
					return raw
				}
				dec[0] ^= 0x01
				return []byte(base64.StdEncoding.EncodeToString(dec))
			},
		})
		_, _, err := f.run("", "fs", "write", "9054", guestTarget, "--from", localFile)
		var typed *clierror.Error
		if !errors.As(err, &typed) || typed.Code != "SW_FS_WRITE_CHECKSUM_MISMATCH" || typed.Status == 0 {
			t.Fatalf("expected non-zero SW_FS_WRITE_CHECKSUM_MISMATCH on sha256 mismatch, got err=%v typed=%+v", err, typed)
		}
		if _, statErr := os.Stat(guestTarget); !os.IsNotExist(statErr) {
			t.Fatalf("corrupted chunked upload must not commit destination; stat err=%v", statErr)
		}
		assertNoStagingFiles(t, guestHome, guestTmp)
	})

	t.Run("multi-chunk mid-stream truncation aborts early and cleans all staging parts", func(t *testing.T) {
		guestHome := t.TempDir()
		guestTmp := t.TempDir()
		hostDir := t.TempDir()
		oldChunk := fsWriteChunkBytes
		fsWriteChunkBytes = 64 * 1024
		t.Cleanup(func() { fsWriteChunkBytes = oldChunk })
		payload := makeIncompressiblePayload(fsWriteChunkBytes*15 + 1024) // 16 chunks + finalize
		localFile := filepath.Join(hostDir, "trunc.bin")
		if err := os.WriteFile(localFile, payload, 0o600); err != nil {
			t.Fatal(err)
		}
		guestTarget := filepath.Join(guestHome, "trunc.bin")

		f, _ := runGuestShellFakeWithHooks(t, guestHome, []string{"TMPDIR=" + guestTmp}, &guestShellFakeHooks{
			mutateStdin: func(callIdx int, raw []byte) []byte {
				if callIdx == 0 {
					return raw[:len(raw)-8]
				}
				return raw
			},
		})
		_, _, err := f.run("", "fs", "write", "9054", guestTarget, "--from", localFile)
		var typed *clierror.Error
		if !errors.As(err, &typed) || typed.Code != "SW_FS_WRITE_CHECKSUM_MISMATCH" || typed.Status == 0 {
			t.Fatalf("expected SW_FS_WRITE_CHECKSUM_MISMATCH on chunk truncation, got err=%v typed=%+v", err, typed)
		}
		// Never reaches all 16 chunks + finalize (17 calls); cancels remaining chunks after failure + runs cleanup.
		if len(f.sent) >= 17 {
			t.Fatalf("expected early abort before uploading all 16 chunks + finalize, got %d calls", len(f.sent))
		}
		if _, statErr := os.Stat(guestTarget); !os.IsNotExist(statErr) {
			t.Fatalf("truncated upload must not commit destination; stat err=%v", statErr)
		}
		assertNoStagingFiles(t, guestHome, guestTmp)
	})

	// The chunk beside the one that fails is still staging when the failure is seen. It
	// must be left to finish before the cleanup runs: cut off, its guest script goes on to
	// write its stage file after the cleanup has removed the others, and that file stays.
	t.Run("a chunk still staging when its sibling fails is cleaned up too", func(t *testing.T) {
		guestHome := t.TempDir()
		guestTmp := t.TempDir()
		payload := makeIncompressiblePayload(fsWriteChunkBytes*2 + 64*1024) // 3 chunks + finalize
		localFile := filepath.Join(t.TempDir(), "slow-sibling.bin")
		if err := os.WriteFile(localFile, payload, 0o600); err != nil {
			t.Fatal(err)
		}
		guestTarget := filepath.Join(guestHome, "slow-sibling.bin")

		failed, cleaning := make(chan struct{}), make(chan struct{})
		var failOnce, cleanOnce sync.Once
		hooks := &guestShellFakeHooks{}
		// idle waits until this call is the only one the guest is running.
		idle := func() {
			for deadline := time.After(5 * time.Second); hooks.inFlight.Load() > 1; {
				select {
				case <-deadline:
					t.Error("the guest was still running another call after 5s")
					return
				case <-time.After(time.Millisecond):
				}
			}
		}
		hooks.beforeExec = func(callIdx int, argv []string) {
			switch {
			case callIdx == 1:
				// Stage only once the first chunk has failed, and then only once a
				// cleanup that did not wait for this chunk has come and gone. A cleanup
				// that does wait never starts while this chunk is held, which the
				// timeout stands for.
				<-failed
				select {
				case <-cleaning:
					idle()
				case <-time.After(100 * time.Millisecond):
				}
			case len(argv) > 2 && strings.Contains(argv[2], `.sw-up-$2".p*`):
				// The cleanup call, by what its script removes, however many chunks the
				// upload stages at once.
				cleanOnce.Do(func() { close(cleaning) })
			}
		}
		hooks.mutateStdin = func(callIdx int, raw []byte) []byte {
			if callIdx == 0 {
				failOnce.Do(func() { close(failed) })
				return raw[:len(raw)-8]
			}
			return raw
		}
		f, _ := runGuestShellFakeWithHooks(t, guestHome, []string{"TMPDIR=" + guestTmp}, hooks)
		_, _, err := f.run("", "fs", "write", "9054", guestTarget, "--from", localFile)
		if errorCode(err) != "SW_FS_WRITE_CHECKSUM_MISMATCH" {
			t.Fatalf("expected SW_FS_WRITE_CHECKSUM_MISMATCH on chunk truncation, got %v", err)
		}
		// Whatever the guest was still running when the command returned has ended before
		// the guest is inspected, so a stage file written late is seen.
		for deadline := time.After(5 * time.Second); hooks.inFlight.Load() != 0; {
			select {
			case <-deadline:
				t.Fatal("a guest call was still running 5s after the upload failed")
			case <-time.After(5 * time.Millisecond):
			}
		}
		if _, statErr := os.Stat(guestTarget); !os.IsNotExist(statErr) {
			t.Fatalf("truncated upload must not commit destination; stat err=%v", statErr)
		}
		assertNoStagingFiles(t, guestHome, guestTmp)
	})
}

func TestMachineCPChunkedBinaryUploadAndCorruptionRejection(t *testing.T) {
	t.Run("chunked binary upload reassembles under guest HOME with mode and sha256", func(t *testing.T) {
		guestHome := t.TempDir()
		guestTmp := t.TempDir()
		hostDir := t.TempDir()
		payload := makeIncompressiblePayload(fsWriteChunkBytes*2 + 12345) // 3 chunks + finalize
		wantSHA := sha256HexBytes(payload)

		localFile := filepath.Join(hostDir, "checkpoint.tar.gz")
		if err := os.WriteFile(localFile, payload, 0o640); err != nil {
			t.Fatal(err)
		}

		f, _ := runGuestShellFakeWithHooks(t, guestHome, []string{"TMPDIR=" + guestTmp}, nil)
		stdout, stderr, err := f.run("", "machine", "cp", localFile, "9054:uploads/checkpoint.tar.gz", "-o", "json")
		if err != nil {
			t.Fatalf("chunked machine cp failed: %v stderr=%q", err, stderr)
		}
		var res machineCPResult
		if err := json.Unmarshal([]byte(stdout), &res); err != nil {
			t.Fatalf("invalid json: %v (%q)", err, stdout)
		}
		if res.Direction != "upload" || res.Bytes != int64(len(payload)) || res.SHA256 != wantSHA {
			t.Fatalf("unexpected cp result: %+v", res)
		}
		if len(f.sent) != 4 {
			t.Fatalf("expected 4 machine.exec.v1 calls (3 chunks + finalize), got %d", len(f.sent))
		}
		guestTarget := filepath.Join(guestHome, "uploads", "checkpoint.tar.gz")
		gotBytes, err := os.ReadFile(guestTarget)
		if err != nil || !bytes.Equal(gotBytes, payload) {
			t.Fatalf("guest file mismatch: err=%v gotLen=%d wantLen=%d", err, len(gotBytes), len(payload))
		}
		info, err := os.Stat(guestTarget)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o640 {
			t.Fatalf("guest mode = %04o, want 0640", info.Mode().Perm())
		}
		assertNoStagingFiles(t, filepath.Dir(guestTarget), guestTmp)
	})

	t.Run("corrupted chunk fails with SW_CP_CHECKSUM_MISMATCH and removes staging file", func(t *testing.T) {
		guestHome := t.TempDir()
		guestTmp := t.TempDir()
		hostDir := t.TempDir()
		payload := makeIncompressiblePayload(fsWriteChunkBytes + 8192)
		localFile := filepath.Join(hostDir, "corrupt.tar.gz")
		if err := os.WriteFile(localFile, payload, 0o644); err != nil {
			t.Fatal(err)
		}

		f, _ := runGuestShellFakeWithHooks(t, guestHome, []string{"TMPDIR=" + guestTmp}, &guestShellFakeHooks{
			mutateStdin: func(callIdx int, raw []byte) []byte {
				if callIdx == 1 {
					dec, err := base64.StdEncoding.DecodeString(string(raw))
					if err == nil && len(dec) > 0 {
						dec[len(dec)-1] ^= 0xff
						return []byte(base64.StdEncoding.EncodeToString(dec))
					}
				}
				return raw
			},
		})
		_, _, err := f.run("", "machine", "cp", localFile, "9054:uploads/corrupt.tar.gz")
		var typed *clierror.Error
		if !errors.As(err, &typed) || typed.Code != "SW_CP_CHECKSUM_MISMATCH" || typed.Status == 0 {
			t.Fatalf("expected SW_CP_CHECKSUM_MISMATCH, got err=%v typed=%+v", err, typed)
		}
		guestTarget := filepath.Join(guestHome, "uploads", "corrupt.tar.gz")
		if _, statErr := os.Stat(guestTarget); !os.IsNotExist(statErr) {
			t.Fatalf("corrupted machine cp must not commit destination; stat err=%v", statErr)
		}
		assertNoStagingFiles(t, filepath.Dir(guestTarget), guestTmp)
	})
}

func TestGuestSHA256FallbackWithoutSha256sum(t *testing.T) {
	python3Path := "/usr/bin/python3"
	if _, err := os.Stat(python3Path); err != nil {
		var lookErr error
		python3Path, lookErr = exec.LookPath("python3")
		if lookErr != nil {
			t.Skip("python3 not available in test environment")
		}
	}
	// Build a minimal PATH directory containing symlinks to coreutils + python3, excluding sha256sum/shasum.
	binDir := t.TempDir()
	for _, tool := range []string{"sh", "bash", "env", "base64", "wc", "tr", "mkdir", "dirname", "chmod", "mv", "rm"} {
		if p, lookErr := exec.LookPath(tool); lookErr == nil {
			_ = os.Symlink(p, filepath.Join(binDir, tool))
		}
	}
	_ = os.Symlink(python3Path, filepath.Join(binDir, "python3"))

	guestHome := t.TempDir()
	guestTarget := filepath.Join(guestHome, "fallback.bin")
	payload := makeBinaryPayload(256)

	f := runGuestShellFake(t, guestHome, []string{"PATH=" + binDir}, nil)
	_, stderr, err := f.run(string(payload), "fs", "write", "9054", guestTarget)
	if err != nil {
		t.Fatalf("fs write with python3 sha256 fallback failed: %v stderr=%q", err, stderr)
	}
	got, err := os.ReadFile(guestTarget)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("fallback written payload mismatch: err=%v len=%d", err, len(got))
	}
}

func TestFSWriteSensitiveModeStreamsWithoutPersistingIntentStdin(t *testing.T) {
	guestHome := t.TempDir()
	guestTarget := filepath.Join(guestHome, "remote.env")
	sentinel := "SENTINEL_R2_SECRET_8421"
	payload := "export AWS_SECRET_ACCESS_KEY='" + sentinel + "'\n"
	encodedPayload := base64.StdEncoding.EncodeToString([]byte(payload))

	f := runGuestShellFake(t, guestHome, nil, nil)
	_, stderr, err := f.run(payload, "fs", "write", "9054", guestTarget, "--mode", "0600")
	if err != nil {
		t.Fatalf("fs write --mode 0600 failed: %v stderr=%q", err, stderr)
	}
	got, err := os.ReadFile(guestTarget)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != payload {
		t.Fatalf("written payload = %q, want %q", string(got), payload)
	}
	info, err := os.Stat(guestTarget)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("guest mode = %04o, want 0600", info.Mode().Perm())
	}

	if len(f.sent) == 0 {
		t.Fatalf("expected at least one submitted intent")
	}
	for i, sent := range f.sent {
		args := sent.Arguments
		if stream, _ := args["stream"].(bool); !stream {
			t.Fatalf("intent %d did not stream sensitive 0600 upload: args=%v", i, args)
		}
		if _, hasStdin := args["stdin"]; hasStdin {
			t.Fatalf("intent %d persisted inline stdin for sensitive 0600 upload", i)
		}
		raw, marshalErr := json.Marshal(sent)
		if marshalErr != nil {
			t.Fatal(marshalErr)
		}
		if strings.Contains(string(raw), sentinel) || strings.Contains(string(raw), encodedPayload) {
			t.Fatalf("intent %d leaked sensitive payload into persisted operation arguments: %s", i, string(raw))
		}
	}
}

func TestFSWriteStreamFlagAndChunkedUmask(t *testing.T) {
	t.Run("stream flag forces streaming even without owner-only mode", func(t *testing.T) {
		guestHome := t.TempDir()
		guestTarget := filepath.Join(guestHome, "streamed.txt")
		sentinel := "SENTINEL_STREAM_FLAG_5521"
		f := runGuestShellFake(t, guestHome, nil, nil)
		_, stderr, err := f.run(sentinel, "fs", "write", "9054", guestTarget, "--mode", "0644", "--stream")
		if err != nil {
			t.Fatalf("fs write --stream failed: %v stderr=%q", err, stderr)
		}
		if len(f.sent) == 0 {
			t.Fatal("expected at least one submitted intent")
		}
		for i, sent := range f.sent {
			if stream, _ := sent.Arguments["stream"].(bool); !stream {
				t.Fatalf("intent %d did not stream with --stream: args=%v", i, sent.Arguments)
			}
			if _, hasStdin := sent.Arguments["stdin"]; hasStdin {
				t.Fatalf("intent %d persisted inline stdin with --stream", i)
			}
		}
	})

	t.Run("chunked upload creates staging files with owner-only permissions", func(t *testing.T) {
		guestHome := t.TempDir()
		guestTmp := t.TempDir()
		guestTarget := filepath.Join(guestHome, "chunked-secret.bin")
		payload := makeIncompressiblePayload(fsWriteChunkBytes + 4096)

		var sawStagePerm bool
		var badPerm os.FileMode
		f, _ := runGuestShellFakeWithHooks(t, guestHome, []string{"TMPDIR=" + guestTmp}, &guestShellFakeHooks{
			beforeExec: func(callIdx int, argv []string) {
				entries, _ := os.ReadDir(guestTmp)
				for _, e := range entries {
					if strings.HasPrefix(e.Name(), ".sw-up-") {
						if info, statErr := e.Info(); statErr == nil {
							sawStagePerm = true
							if info.Mode().Perm()&0o077 != 0 {
								badPerm = info.Mode().Perm()
							}
						}
					}
				}
			},
		})
		_, stderr, err := f.run(string(payload), "fs", "write", "9054", guestTarget, "--mode", "0600", "--stream")
		if err != nil {
			t.Fatalf("chunked sensitive fs write failed: %v stderr=%q", err, stderr)
		}
		if !sawStagePerm {
			t.Fatal("expected to observe at least one staging chunk file in TMPDIR")
		}
		if badPerm != 0 {
			t.Fatalf("staging chunk had group/other permissions %04o; want owner-only (umask 077)", badPerm)
		}
		info, err := os.Stat(guestTarget)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("guest mode = %04o, want 0600", info.Mode().Perm())
		}
	})
}

func TestRunUploadExecReleasesTransferSlotDuringBackoff(t *testing.T) {
	origRetries, origDelay := fsReadMaxChunkRetries, fsReadRetryBaseDelay
	fsReadMaxChunkRetries = 1
	fsReadRetryBaseDelay = 60 * time.Millisecond
	t.Cleanup(func() {
		fsReadMaxChunkRetries = origRetries
		fsReadRetryBaseDelay = origDelay
	})

	f := startExecFakeDaemon(t)
	var attempts atomic.Int32
	failedAt := make(chan struct{}, 1)
	f.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
		if attempts.Add(1) == 1 {
			failedAt <- struct{}{}
			return 0, "", "", providerFault("SW_DAEMON_FAILED", "outcome unknown (502 Bad Gateway)")
		}
		return 0, "ok", "", nil
	}

	access := newDaemonAccess(f.socket, f.intents, os.Stderr)
	access.transfers = make(chan struct{}, 1)

	done := make(chan error, 1)
	go func() {
		_, err := runUploadExec(t.Context(), t.Context(), access, false, func() daemonExecRequest {
			return daemonExecRequest{Machine: "9054", Argv: []string{"true"}, TimeoutSeconds: 10}
		})
		done <- err
	}()

	<-failedAt
	// Shortly after the first attempt returns, the single slot must be free during backoff sleep.
	time.Sleep(10 * time.Millisecond)
	select {
	case access.transfers <- struct{}{}:
		<-access.transfers
	default:
		t.Fatal("transfer semaphore slot remained held during retry backoff sleep")
	}
	if err := <-done; err != nil {
		t.Fatalf("runUploadExec failed: %v", err)
	}
	if got := attempts.Load(); got != 2 {
		t.Fatalf("expected 2 attempts, got %d", got)
	}
}
