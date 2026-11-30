package guestinfo

import (
	"bytes"
	"strings"
	"testing"
)

func TestRenderTopAndDescribeProcess(t *testing.T) {
	var buf bytes.Buffer
	err := RenderTop(&buf, TopResult{
		Machine:       "demo",
		MemoryTotalMB: 4096,
		MemoryAvailMB: 2048,
		Processes: []Process{
			{PID: 101, User: "dev", RSSMB: 512, CPU: 12.5, Elapsed: "05:00", Command: "java", Role: "mis"},
			{PID: 202, User: "dev", RSSMB: 64, CPU: 1.0, Elapsed: "01:00", Command: "node"},
		},
	})
	if err != nil {
		t.Fatalf("RenderTop: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, "memory: 2048 MB used of 4096 MB (2048 MB available)") {
		t.Fatalf("missing memory header in:\n%s", out)
	}
	if !strings.Contains(out, "101") || !strings.Contains(out, "mis") {
		t.Fatalf("missing process row in:\n%s", out)
	}
	if got := DescribeProcess("java", "mis"); got != "(java, mis)" {
		t.Fatalf("DescribeProcess = %q", got)
	}
	if got := DescribeProcess("node", ""); got != "(node)" {
		t.Fatalf("DescribeProcess = %q", got)
	}
}

func TestVerdictAndKnownSelection(t *testing.T) {
	if got := Verdict([]DiagnosticCheck{{Name: "a", Status: CheckChecked, Required: true}}, nil); got != VerdictNoFault {
		t.Fatalf("Verdict = %q", got)
	}
	if got := Verdict([]DiagnosticCheck{{Name: "a", Status: CheckUnavailable, Required: true}}, nil); got != VerdictUnknown {
		t.Fatalf("Verdict = %q", got)
	}
	if got := Verdict(nil, []DiagnosticFinding{{Cause: "boom"}}); got != VerdictFault {
		t.Fatalf("Verdict = %q", got)
	}
	if !KnownSelection(RefSourceRemote, "") || !KnownSelection(RefSourceWorktree, FallbackDirtyWorktree) || KnownSelection(RefSourceWorktree, "") {
		t.Fatal("KnownSelection vocabulary mismatch")
	}
}
