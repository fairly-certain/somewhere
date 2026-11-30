//go:build linux

package baseinputs

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPackDataExecutesTheSealedApprovedWorker(t *testing.T) {
	if os.Geteuid() != 1000 {
		t.Skip("the protected builder's ordinary account owns the approved worker")
	}
	t.Setenv("SOMEWHERE_DB_PASSWORD", "unissued-fixture-secret")
	directory := t.TempDir()
	guest := filepath.Join(directory, "provision", "guest")
	if err := os.MkdirAll(guest, 0o700); err != nil {
		t.Fatal(err)
	}
	programPath := filepath.Join(guest, "workload-guest")
	program := []byte(`#!/bin/sh
set -eu
test "$1" = base-data
test "$2" = verify
test -z "${SOMEWHERE_DB_PASSWORD:-}"
test -e /proc/self/fd/3
IFS= read -r request
case "$request" in
    *'"plan_sha256":"fixture"'*) ;;
    *) exit 2 ;;
esac
if IFS= read -r unissued; then exit 3; fi
printf '%s\n' '{"local_version":"16.1"}'
`)
	if err := os.WriteFile(programPath, program, 0o755); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	if bad, err := verifiedPackWorker(t.Context(), root, strings.Repeat("b", 64)); err == nil {
		_ = bad.Close()
		t.Fatal("approved digest mismatch accepted")
	}
	verified, err := verifiedPackWorker(t.Context(), root, sum(program))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = verified.Close() })
	if err := os.WriteFile(programPath, []byte("#!/bin/sh\nexit 99\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	lease, err := os.CreateTemp(directory, "lease")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lease.Close() })
	worker := packDataWorker{program: verified, home: directory, user: "fixture", lease: lease}
	reply, err := worker.call(t.Context(), "verify", packDataRequest{PlanSHA256: "fixture"}, nil, nil)
	if err != nil || reply.LocalVersion != "16.1" {
		t.Fatalf("checked worker failed or executed changed bytes: version %q, err %v", reply.LocalVersion, err)
	}
}
