package cli

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
)

func TestFSReadFullAndLineRangesAndJSON(t *testing.T) {
	stubRepoManifest(t, testRepoManifest)
	f := startExecFakeDaemon(t)
	bigContent := "\x00\x01\xfe\xff" + strings.Repeat("0123456789abcdef", 8192) // 128 KiB binary-safe (spills to artifact)
	f.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
		argv, _ := args["argv"].([]any)
		var cmdStr string
		if len(argv) >= 3 && argv[0] == "sh" && argv[1] == "-c" {
			cmdStr, _ = argv[2].(string)
		}
		if (len(argv) > 0 && argv[0] == "base64") || strings.Contains(cmdStr, "base64") {
			return 0, base64.StdEncoding.EncodeToString([]byte(bigContent)) + "\n", "", nil
		}
		if (len(argv) > 0 && argv[0] == "sed") || strings.Contains(cmdStr, "sed ") {
			return 0, "line-2\nline-3\n", "", nil
		}
		return 1, "", "unexpected", nil
	}

	// Full large file read (pipe-clean stdout, 128 KiB hydrated).
	stdout, stderr, err := f.run("", "fs", "read", "9054", "--repo", "frontend", "package.json")
	if err != nil {
		t.Fatalf("fs read failed: %v stderr=%q", err, stderr)
	}
	if stdout != bigContent || stderr != "" {
		t.Fatalf("stdout len=%d want=%d stderr=%q", len(stdout), len(bigContent), stderr)
	}
	if f.sent[0].Arguments["dir"] != "stack/frontends/frontend" {
		t.Fatalf("dir=%v", f.sent[0].Arguments["dir"])
	}

	// Line range with JSON output.
	stdout, _, err = f.run("", "fs", "read", "firecracker/int-9054", "src/app.ts", "--lines", "2:3", "-o", "json")
	if err != nil {
		t.Fatalf("fs read --lines failed: %v", err)
	}
	var rec fsReadRecord
	if err := json.Unmarshal([]byte(stdout), &rec); err != nil {
		t.Fatalf("invalid json: %v (%q)", err, stdout)
	}
	if rec.Content != "line-2\nline-3\n" || rec.Bytes != len("line-2\nline-3\n") || rec.Lines != "2:3" {
		t.Fatalf("rec=%+v", rec)
	}
	argv, _ := f.sent[1].Arguments["argv"].([]any)
	if len(argv) != 5 || argv[0] != "sh" || argv[1] != "-c" || argv[2] != `sed -n '2,3p' < "$1"` || argv[4] != "src/app.ts" {
		t.Fatalf("argv=%+v", argv)
	}

	// Invalid line spec refused before talking to daemon.
	_, _, err = f.run("", "fs", "read", "9054", "a.txt", "--lines", "10:5")
	if err == nil || !strings.Contains(err.Error(), "SW_FS_LINES_INVALID") {
		t.Fatalf("expected SW_FS_LINES_INVALID, got %v", err)
	}
}

func TestFSWriteSmallAndLargeStreamed(t *testing.T) {
	// Small stdin write.
	f := startExecFakeDaemon(t)
	f.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
		return 0, "", "", nil
	}
	stdout, _, err := f.run("hello world\n", "fs", "write", "9054", "notes.txt", "--mode", "0644", "-o", "json")
	if err != nil {
		t.Fatalf("fs write failed: %v", err)
	}
	var rec fsWriteRecord
	if err := json.Unmarshal([]byte(stdout), &rec); err != nil || !rec.Written || rec.Bytes != 12 {
		t.Fatalf("rec=%+v err=%v", rec, err)
	}
	wantB64 := base64.StdEncoding.EncodeToString([]byte("hello world\n"))
	if f.sent[0].Arguments["stdin"] != wantB64 {
		t.Fatalf("stdin=%v want=%s", f.sent[0].Arguments["stdin"], wantB64)
	}

	// Large --from file streams cleanly via stream=true without hitting 4 KiB cap.
	f2 := startExecFakeDaemon(t)
	bigPayload := strings.Repeat("Z", 16<<10)
	localFile := filepath.Join(t.TempDir(), "payload.txt")
	if err := os.WriteFile(localFile, []byte(bigPayload), 0o600); err != nil {
		t.Fatal(err)
	}
	var streamed []byte
	f2.termFrames = func(_ string, inputs func() []contract.TerminalInput) []contract.TerminalFrame {
		for _, in := range inputs() {
			if in.Kind == contract.TerminalInputKindStdin && in.DataBase64 != nil {
				raw, _ := base64.StdEncoding.DecodeString(*in.DataBase64)
				streamed = append(streamed, raw...)
			}
		}
		code := 0
		return []contract.TerminalFrame{{Kind: contract.TerminalFrameKindExit, Status: &code}}
	}
	stdout, _, err = f2.run("", "fs", "write", "9054", "big.txt", "--from", localFile)
	if err != nil {
		t.Fatalf("large fs write failed: %v", err)
	}
	if !strings.Contains(stdout, "wrote 16384 bytes") {
		t.Fatalf("stdout=%q", stdout)
	}
	decoded, err := base64.StdEncoding.DecodeString(string(streamed))
	if err != nil || string(decoded) != bigPayload {
		t.Fatalf("decoded len=%d want=%d err=%v", len(decoded), len(bigPayload), err)
	}
	if f2.sent[0].Arguments["stream"] != true {
		t.Fatalf("expected stream=true for large write, got %+v", f2.sent[0].Arguments)
	}
}

func TestFSPatchExactAndDiffAndLS(t *testing.T) {
	f := startExecFakeDaemon(t)
	f.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
		argv, _ := args["argv"].([]any)
		switch argv[0] {
		case "python3":
			if len(argv) >= 3 && strings.Contains(argv[2].(string), "os.scandir") {
				return 0, `[{"name":"src","type":"dir","size":4096,"mode":"0755","mtime":1700000000},{"name":"README.md","type":"file","size":128,"mode":"0644","mtime":1700000001}]`, "", nil
			}
			return 0, `{"replacements":1,"bytes":42}`, "", nil
		case "patch":
			return 0, "patching file app.ts\n", "", nil
		}
		return 1, "", "unexpected", nil
	}

	// Exact replace.
	stdout, _, err := f.run("", "fs", "patch", "9054", "app.ts", "--old", "foo", "--new", "bar", "-o", "json")
	if err != nil {
		t.Fatalf("fs patch exact failed: %v", err)
	}
	var patchRec fsPatchRecord
	if err := json.Unmarshal([]byte(stdout), &patchRec); err != nil || !patchRec.Patched || patchRec.Replacements != 1 || patchRec.Mode != "exact" {
		t.Fatalf("patchRec=%+v err=%v", patchRec, err)
	}

	// Unified diff via stdin.
	diffText := "--- a/app.ts\n+++ b/app.ts\n@@ -1 +1 @@\n-foo\n+bar\n"
	stdout, _, err = f.run(diffText, "fs", "patch", "9054", "app.ts", "--diff", "-", "-o", "json")
	if err != nil {
		t.Fatalf("fs patch --diff failed: %v", err)
	}
	if err := json.Unmarshal([]byte(stdout), &patchRec); err != nil || !patchRec.Patched || patchRec.Mode != "diff" {
		t.Fatalf("patchRec=%+v err=%v", patchRec, err)
	}

	// Directory listing (JSON + table).
	stdout, _, err = f.run("", "fs", "ls", "9054", "--repo", "frontend", "-o", "json")
	if err != nil {
		t.Fatalf("fs ls -o json failed: %v", err)
	}
	var lsRec fsListRecord
	if err := json.Unmarshal([]byte(stdout), &lsRec); err != nil || len(lsRec.Entries) != 2 || lsRec.Entries[0].Name != "src" {
		t.Fatalf("lsRec=%+v err=%v", lsRec, err)
	}
	stdout, _, err = f.run("", "fs", "ls", "9054", "--all")
	if err != nil || !strings.Contains(stdout, "README.md") || !strings.Contains(stdout, "TYPE") {
		t.Fatalf("fs ls table err=%v stdout=%q", err, stdout)
	}
}

// fastFS answers forge fs's workspace verbs from files in memory, recording each call.
type fastFS struct {
	files   map[string]string
	calls   []string
	args    []map[string]any
	patches []map[string]any
}

func (fs *fastFS) serve(verb string, args map[string]any) (int, map[string]any) {
	fs.calls = append(fs.calls, verb)
	fs.args = append(fs.args, args)
	switch verb {
	case "read":
		items, _ := args["items"].([]any)
		item, _ := items[0].(map[string]any)
		p, _ := item["path"].(string)
		content, ok := fs.files[p]
		if !ok {
			return http.StatusOK, map[string]any{"output": map[string]any{"items": []any{map[string]any{
				"path": p, "exists": false, "truncated": false, "content": "",
				"error": map[string]any{"code": "not_found", "message": "no such file"},
			}}}}
		}
		sum := sha256.Sum256([]byte(content))
		digest := "sha256:" + hex.EncodeToString(sum[:])
		if offset, ok := item["byte_offset"].(float64); ok {
			content = content[int(offset):]
		}
		out := map[string]any{"path": p, "exists": true, "sha256": digest, "content": content, "truncated": false}
		if len(content) > 4 && item["byte_offset"] == nil {
			// The first answer stops half-way, as a read over its budget does.
			half := len(content) / 2
			out["content"], out["truncated"], out["next_byte_offset"] = content[:half], true, half
		}
		return http.StatusOK, map[string]any{"output": map[string]any{"items": []any{out}}}
	case "list":
		return http.StatusOK, map[string]any{"output": map[string]any{"entries": []any{
			map[string]any{"path": "src/zeta.ts", "kind": "file", "size": 10, "mode": 0o644, "mtime_ms": 1700000001000},
			map[string]any{"path": "src/alpha", "kind": "directory", "size": 4096, "mode": 0o755, "mtime_ms": 1700000000000},
			map[string]any{"path": "src/.hidden", "kind": "file", "size": 1, "mode": 0o600, "mtime_ms": 1700000000000},
		}}}
	}
	return http.StatusNotFound, map[string]any{}
}

func (fs *fastFS) patch(args map[string]any) (map[string]any, *contract.ErrorDetail) {
	fs.patches = append(fs.patches, args)
	edits, _ := args["edits"].([]any)
	edit, _ := edits[0].(map[string]any)
	if edit["target"] == "missing" {
		reason := "SW_WORKSPACE_PATCH_REFUSED"
		return nil, &contract.ErrorDetail{Code: "failed", Reason: &reason,
			Message: "the patch was refused with nothing written: target_not_found: not in app.ts (edit 0, app.ts)"}
	}
	return map[string]any{"operation": "op_patch", "applied": true, "touched": []any{edit["path"]}}, nil
}

func TestFSReadAndLSUseTheWorkspaceVerbsOutsideAnOperation(t *testing.T) {
	stubRepoManifest(t, testRepoManifest)
	f := startExecFakeDaemon(t)
	fs := &fastFS{files: map[string]string{"src/app.ts": "line-1\nline-2\nline-3\n"}}
	f.workspaceFS = fs.serve
	f.execHandler = func(map[string]any) (int, string, string, *contract.ErrorDetail) {
		t.Fatal("machine.exec.v1 ran for a read the workspace verbs serve")
		return 1, "", "", nil
	}

	stdout, _, err := f.run("", "fs", "read", "9054", "--repo", "frontend", "src/app.ts")
	if err != nil {
		t.Fatalf("fs read: %v", err)
	}
	if stdout != "line-1\nline-2\nline-3\n" {
		t.Fatalf("a truncated read is followed to the end: %q", stdout)
	}
	if len(fs.calls) != 2 || fs.args[0]["repository"] != "frontends/frontend" || fs.args[0]["machine"] != "firecracker/int-9054" {
		t.Fatalf("calls=%v args=%v", fs.calls, fs.args)
	}
	items, _ := fs.args[1]["items"].([]any)
	if next, _ := items[0].(map[string]any); next["byte_offset"] != float64(10) {
		t.Fatalf("the second read continues at the next byte offset: %v", next)
	}

	stdout, _, err = f.run("", "fs", "ls", "9054", "src", "-o", "json")
	if err != nil {
		t.Fatalf("fs ls: %v", err)
	}
	var rec fsListRecord
	if err := json.Unmarshal([]byte(stdout), &rec); err != nil {
		t.Fatalf("invalid json: %v (%q)", err, stdout)
	}
	if len(rec.Entries) != 2 || rec.Entries[0].Name != "alpha" || rec.Entries[0].Type != "dir" ||
		rec.Entries[0].Mode != "0755" || rec.Entries[1].Mtime != 1700000001 {
		t.Fatalf("entries=%+v", rec.Entries)
	}
	if last := fs.args[len(fs.args)-1]; last["root"] != "~" || last["path"] != "src" || last["include_hidden"] != false {
		t.Fatalf("list args=%v", last)
	}

	_, _, err = f.run("", "fs", "read", "9054", "src/none.ts")
	if err == nil || !strings.Contains(err.Error(), "not_found") {
		t.Fatalf("a missing file is refused with the verb's code, got %v", err)
	}
	if len(f.sent) != 0 {
		t.Fatalf("no Intent was submitted: %+v", f.sent)
	}
}

func TestFSWriteAndPatchAreWorkspacePatchSteps(t *testing.T) {
	stubRepoManifest(t, testRepoManifest)
	f := startExecFakeDaemon(t)
	fs := &fastFS{}
	f.workspacePatch = fs.patch

	stdout, _, err := f.run("hello\n", "fs", "write", "9054", "notes.txt", "-o", "json")
	if err != nil {
		t.Fatalf("fs write: %v", err)
	}
	var wrote fsWriteRecord
	if err := json.Unmarshal([]byte(stdout), &wrote); err != nil || !wrote.Written || wrote.Bytes != 6 || wrote.Operation != "op_patch" {
		t.Fatalf("rec=%+v err=%v", wrote, err)
	}
	edits, _ := fs.patches[0]["edits"].([]any)
	edit, _ := edits[0].(map[string]any)
	if edit["op"] != "write_file" || edit["content_base64"] != base64.StdEncoding.EncodeToString([]byte("hello\n")) ||
		edit["create_parents"] != true || fs.patches[0]["root"] != "~" {
		t.Fatalf("patch=%v", fs.patches[0])
	}
	if f.sent[0].Capability != "workspace.patch.v1" {
		t.Fatalf("sent=%+v", f.sent)
	}

	stdout, _, err = f.run("", "fs", "patch", "9054", "app.ts", "--repo", "frontend", "--old", "foo", "--new", "bar", "-o", "json")
	if err != nil {
		t.Fatalf("fs patch: %v", err)
	}
	var patched fsPatchRecord
	if err := json.Unmarshal([]byte(stdout), &patched); err != nil || !patched.Patched || patched.Replacements != 1 {
		t.Fatalf("rec=%+v err=%v", patched, err)
	}
	edits, _ = fs.patches[1]["edits"].([]any)
	edit, _ = edits[0].(map[string]any)
	if edit["op"] != "replace_exact" || edit["target"] != "foo" || edit["replacement"] != "bar" ||
		fs.patches[1]["repository"] != "frontends/frontend" {
		t.Fatalf("patch=%v", fs.patches[1])
	}

	_, _, err = f.run("", "fs", "patch", "9054", "app.ts", "--old", "missing", "--new", "x")
	var typed *clierror.Error
	if !errors.As(err, &typed) || typed.Code != "SW_WORKSPACE_PATCH_REFUSED" || typed.Status != 2 {
		t.Fatalf("a missing target keeps exit 2 with the verb's reason, got %v", err)
	}

	// A mode, which the verb does not take, still writes through machine.exec.v1.
	f.execHandler = func(map[string]any) (int, string, string, *contract.ErrorDetail) { return 0, "", "", nil }
	if _, _, err := f.run("x", "fs", "write", "9054", "run.sh", "--mode", "0755"); err != nil {
		t.Fatalf("fs write --mode: %v", err)
	}
	if last := f.sent[len(f.sent)-1]; last.Capability != "machine.exec.v1" {
		t.Fatalf("sent=%+v", last)
	}
}

func TestParseFSRunTimeoutSeconds(t *testing.T) {
	valid := []struct {
		in   string
		want int
	}{
		{"0", 0},
		{"3", 3},
		{"120", 120},
		{"0s", 0},
		{"3s", 3},
		{"1m30s", 90},
		{"2m", 120},
		{"500ms", 1},
		{"1500ms", 2},
		{"250ms", 1},
		{" 45s ", 45},
	}
	for _, tc := range valid {
		got, err := parseFSRunTimeoutSeconds(tc.in)
		if err != nil {
			t.Fatalf("parseFSRunTimeoutSeconds(%q) unexpected error: %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("parseFSRunTimeoutSeconds(%q) = %d, want %d", tc.in, got, tc.want)
		}
	}

	invalid := []string{"", "   ", "-1", "-3s", "abc", "3x", "1.5"}
	for _, raw := range invalid {
		_, err := parseFSRunTimeoutSeconds(raw)
		var typed *clierror.Error
		if !errors.As(err, &typed) || typed.Code != "SW_FS_RUN_INVALID" {
			t.Fatalf("parseFSRunTimeoutSeconds(%q) expected SW_FS_RUN_INVALID, got err=%v", raw, err)
		}
	}
}

func TestFSRunTimeoutAcceptsDurationAndSeconds(t *testing.T) {
	cases := []struct {
		flag string
		want float64
	}{
		{"3", 3},
		{"120", 120},
		{"3s", 3},
		{"1m30s", 90},
		{"500ms", 1},
	}
	for _, tc := range cases {
		f := startExecFakeDaemon(t)
		f.execHandler = func(map[string]any) (int, string, string, *contract.ErrorDetail) {
			return 0, "ok\n", "", nil
		}
		stdout, stderr, err := f.run("", "fs", "run", "9054", "--timeout", tc.flag, "--", "echo", "ok")
		if err != nil {
			t.Fatalf("fs run --timeout %s failed: %v stderr=%q", tc.flag, err, stderr)
		}
		if stdout != "ok\n" {
			t.Fatalf("stdout=%q want %q", stdout, "ok\n")
		}
		if len(f.sent) != 1 {
			t.Fatalf("expected 1 machine.exec.v1 call, got %d", len(f.sent))
		}
		if got := f.sent[0].Arguments["timeout_seconds"]; got != tc.want {
			t.Fatalf("--timeout %s sent timeout_seconds=%v (%T), want %v", tc.flag, got, got, tc.want)
		}
	}

	f := startExecFakeDaemon(t)
	_, _, err := f.run("", "fs", "run", "9054", "--timeout", "not-a-duration", "--", "echo", "ok")
	var typed *clierror.Error
	if !errors.As(err, &typed) || typed.Code != "SW_FS_RUN_INVALID" {
		t.Fatalf("expected SW_FS_RUN_INVALID for invalid --timeout, got err=%v", err)
	}
	if len(f.sent) != 0 {
		t.Fatalf("invalid --timeout must fail before contacting daemon, got %d calls", len(f.sent))
	}
}
