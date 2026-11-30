package kernel

import (
	"errors"
	"testing"
)

func TestCursorRoundTripAndRejection(t *testing.T) {
	daemonID := string(PrefixDaemon) + "_" + encodeULID([16]byte{1, 2, 3, 4})
	want := Cursor{Authority: daemonID, Epoch: 3, Seq: 42}
	got, err := ParseCursor(want.String())
	if err != nil {
		t.Fatalf("ParseCursor(%q): %v", want.String(), err)
	}
	if got != want {
		t.Fatalf("ParseCursor(%q) = %+v, want %+v", want.String(), got, want)
	}
	for _, bad := range []string{"", "not-a-cursor", daemonID + ":-1:0", daemonID + ":0:-1"} {
		if _, err := ParseCursor(bad); err == nil {
			t.Errorf("ParseCursor(%q) succeeded, want error", bad)
		}
	}
}

func TestGenerationsRequireChecksSubjectValues(t *testing.T) {
	epoch := int64(7)
	model := "demo-model"
	g := Generations{DaemonEpoch: &epoch, Model: &model}
	if err := g.Require(
		Precondition{Subject: SubjectDaemonEpoch, ID: "daemon", Expected: int64(7)},
		Precondition{Subject: SubjectModel, ID: "run", Expected: "demo-model"},
	); err != nil {
		t.Fatalf("Require matching preconditions: %v", err)
	}
	err := g.Require(Precondition{Subject: SubjectDaemonEpoch, ID: "daemon", Expected: int64(8)})
	var refusal *Error
	if !errors.As(err, &refusal) || refusal.Code != CodeStaleGeneration {
		t.Fatalf("Require mismatch = %v, want %s refusal", err, CodeStaleGeneration)
	}
}
