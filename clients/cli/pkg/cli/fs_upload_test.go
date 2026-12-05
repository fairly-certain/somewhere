package cli

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
)

// runGuestShellFake wires an execFakeDaemon so every machine.exec.v1 call (inline or
// streamed) executes the real POSIX `sh -c ...` command inside guestHome. The optional
// mutateStdin hook receives (callIndex, rawStdinBytes) and can truncate or corrupt the
// stream before it reaches the guest shell.
func runGuestShellFake(t *testing.T, guestHome string, extraEnv []string, mutateStdin func(callIdx int, raw []byte) []byte) *execFakeDaemon {
	t.Helper()
	f := startExecFakeDaemon(t)
	execShell := func(args map[string]any, stdinBytes []byte, callIdx int) (int, string, string) {
		rawArgv, _ := args["argv"].([]any)
		argv := make([]string, len(rawArgv))
		for i, a := range rawArgv {
			argv[i], _ = a.(string)
		}
		if mutateStdin != nil && len(stdinBytes) > 0 {
			stdinBytes = mutateStdin(callIdx, stdinBytes)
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
		callIdx := len(f.sent) - 1
		args := f.sent[callIdx].Arguments
		f.mu.Unlock()
		_ = opID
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
	return f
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

func assertNoStagingFiles(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), ".sw.tmp.") {
			t.Fatalf("leftover staging temp file found in %s: %s", dir, e.Name())
		}
	}
}

func TestFSWriteChunkedBinaryPayloadReassemblesAndVerifiesSHA256(t *testing.T) {
	guestHome := t.TempDir()
	hostDir := t.TempDir()
	payload := makeBinaryPayload(fsWriteChunkBytes*2 + 73*1024 + 19) // > 1 MiB -> 3 chunks + finalize
	wantSHA := sha256HexBytes(payload)

	localFile := filepath.Join(hostDir, "weights.tar.gz")
	if err := os.WriteFile(localFile, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	guestTarget := filepath.Join(guestHome, "nested", "weights.tar.gz")

	f := runGuestShellFake(t, guestHome, nil, nil)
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
	assertNoStagingFiles(t, filepath.Dir(guestTarget))
}

func TestFSWriteTruncatedOrCorruptedGuestFailsNonZeroAndCleansStaging(t *testing.T) {
	t.Run("single-stream truncated payload fails non-zero and leaves destination untouched", func(t *testing.T) {
		guestHome := t.TempDir()
		hostDir := t.TempDir()
		payload := makeBinaryPayload(16 * 1024)
		localFile := filepath.Join(hostDir, "part_237.bin")
		if err := os.WriteFile(localFile, payload, 0o600); err != nil {
			t.Fatal(err)
		}
		guestTarget := filepath.Join(guestHome, "part_237.bin")

		f := runGuestShellFake(t, guestHome, nil, func(_ int, raw []byte) []byte {
			// Truncate 4 base64 chars (= 3 decoded bytes) to simulate silent stream drop.
			return raw[:len(raw)-4]
		})
		_, _, err := f.run("", "fs", "write", "9054", guestTarget, "--from", localFile)
		var typed *clierror.Error
		if !errors.As(err, &typed) || typed.Code != "SW_FS_WRITE_CHECKSUM_MISMATCH" || typed.Status == 0 {
			t.Fatalf("expected non-zero SW_FS_WRITE_CHECKSUM_MISMATCH, got err=%v typed=%+v", err, typed)
		}
		if _, statErr := os.Stat(guestTarget); !os.IsNotExist(statErr) {
			t.Fatalf("corrupted upload must not commit destination file; stat err=%v", statErr)
		}
		assertNoStagingFiles(t, guestHome)
	})

	t.Run("multi-chunk bit flip fails finalize sha256 verification and removes staging file", func(t *testing.T) {
		guestHome := t.TempDir()
		hostDir := t.TempDir()
		payload := makeBinaryPayload(fsWriteChunkBytes + 128*1024) // 2 chunks + finalize
		localFile := filepath.Join(hostDir, "dataset.tar.gz")
		if err := os.WriteFile(localFile, payload, 0o600); err != nil {
			t.Fatal(err)
		}
		guestTarget := filepath.Join(guestHome, "dataset.tar.gz")

		f := runGuestShellFake(t, guestHome, nil, func(callIdx int, raw []byte) []byte {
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
		})
		_, _, err := f.run("", "fs", "write", "9054", guestTarget, "--from", localFile)
		var typed *clierror.Error
		if !errors.As(err, &typed) || typed.Code != "SW_FS_WRITE_CHECKSUM_MISMATCH" || typed.Status == 0 {
			t.Fatalf("expected non-zero SW_FS_WRITE_CHECKSUM_MISMATCH on sha256 mismatch, got err=%v typed=%+v", err, typed)
		}
		if _, statErr := os.Stat(guestTarget); !os.IsNotExist(statErr) {
			t.Fatalf("corrupted chunked upload must not commit destination; stat err=%v", statErr)
		}
		assertNoStagingFiles(t, guestHome)
	})

	t.Run("multi-chunk mid-stream truncation aborts immediately on failing chunk", func(t *testing.T) {
		guestHome := t.TempDir()
		hostDir := t.TempDir()
		payload := makeBinaryPayload(fsWriteChunkBytes*2 + 64*1024) // would be 3 chunks + finalize
		localFile := filepath.Join(hostDir, "trunc.bin")
		if err := os.WriteFile(localFile, payload, 0o600); err != nil {
			t.Fatal(err)
		}
		guestTarget := filepath.Join(guestHome, "trunc.bin")

		f := runGuestShellFake(t, guestHome, nil, func(callIdx int, raw []byte) []byte {
			if callIdx == 0 {
				return raw[:len(raw)-8]
			}
			return raw
		})
		_, _, err := f.run("", "fs", "write", "9054", guestTarget, "--from", localFile)
		var typed *clierror.Error
		if !errors.As(err, &typed) || typed.Code != "SW_FS_WRITE_CHECKSUM_MISMATCH" || typed.Status == 0 {
			t.Fatalf("expected SW_FS_WRITE_CHECKSUM_MISMATCH on chunk 0 truncation, got err=%v typed=%+v", err, typed)
		}
		// Chunk 0 failed + best-effort cleanup = 2 calls (never uploaded chunks 1 & 2 or finalize).
		if len(f.sent) != 2 {
			t.Fatalf("expected early abort after chunk 0 + cleanup (2 calls), got %d calls", len(f.sent))
		}
		assertNoStagingFiles(t, guestHome)
	})
}

func TestMachineCPChunkedBinaryUploadAndCorruptionRejection(t *testing.T) {
	t.Run("chunked binary upload reassembles under guest HOME with mode and sha256", func(t *testing.T) {
		guestHome := t.TempDir()
		hostDir := t.TempDir()
		payload := makeBinaryPayload(fsWriteChunkBytes*2 + 12345) // 3 chunks + finalize
		wantSHA := sha256HexBytes(payload)

		localFile := filepath.Join(hostDir, "checkpoint.tar.gz")
		if err := os.WriteFile(localFile, payload, 0o640); err != nil {
			t.Fatal(err)
		}

		f := runGuestShellFake(t, guestHome, nil, nil)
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
		assertNoStagingFiles(t, filepath.Dir(guestTarget))
	})

	t.Run("corrupted chunk fails with SW_CP_CHECKSUM_MISMATCH and removes staging file", func(t *testing.T) {
		guestHome := t.TempDir()
		hostDir := t.TempDir()
		payload := makeBinaryPayload(fsWriteChunkBytes + 8192)
		localFile := filepath.Join(hostDir, "corrupt.tar.gz")
		if err := os.WriteFile(localFile, payload, 0o644); err != nil {
			t.Fatal(err)
		}

		f := runGuestShellFake(t, guestHome, nil, func(callIdx int, raw []byte) []byte {
			if callIdx == 1 {
				dec, err := base64.StdEncoding.DecodeString(string(raw))
				if err == nil && len(dec) > 0 {
					dec[len(dec)-1] ^= 0xff
					return []byte(base64.StdEncoding.EncodeToString(dec))
				}
			}
			return raw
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
		assertNoStagingFiles(t, filepath.Dir(guestTarget))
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
