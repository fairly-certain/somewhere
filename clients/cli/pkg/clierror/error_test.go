package clierror

import (
	"errors"
	"strings"
	"testing"
)

func TestErrorRendersActionableContext(t *testing.T) {
	err := New("SOMEWHERE_TEST", "operation failed").
		WithCause(errors.New("inner")).
		WithHint("inspect the target").
		WithSuggestions("forge doctor", "forge --help").
		WithExitCode(7)

	for _, want := range []string{"SOMEWHERE_TEST", "operation failed", "inner", "inspect the target", "forge doctor"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q does not contain %q", err.Error(), want)
		}
	}
	if got := ExitCode(err); got != 7 {
		t.Fatalf("ExitCode() = %d, want 7", got)
	}
}

func TestQuietErrorKeepsItsStatus(t *testing.T) {
	err := New("SW_PICKER_CANCELLED", "cancelled").WithQuiet().WithExitCode(130)
	if !IsQuiet(err) || ExitCode(err) != 130 {
		t.Fatalf("quiet=%t exit=%d", IsQuiet(err), ExitCode(err))
	}
	if IsQuiet(New("SW_X", "loud")) || IsQuiet(errors.New("plain")) {
		t.Fatal("only errors marked quiet are quiet")
	}
}

// A cause that only repeats the message, as a daemon's refusal kept as its error's cause
// does, prints once; any other cause still follows the message.
func TestACauseThatRepeatsTheMessagePrintsOnce(t *testing.T) {
	refusal := errors.New("op_1 cannot be undone by Forge")
	err := New("SW_UNDO_NO_COMPENSATION", refusal.Error()).WithCause(refusal).WithHint("Its effect remains")
	if got, want := err.Error(), "SW_UNDO_NO_COMPENSATION: op_1 cannot be undone by Forge\n\nHint: Its effect remains"; got != want {
		t.Fatalf("error %q, want %q", got, want)
	}
	if !errors.Is(err, refusal) {
		t.Fatal("the cause is no longer unwrapped")
	}
}

func TestOperationIDAppearsOnceInErrorRendering(t *testing.T) {
	err := New("SW_MACHINE_FACTS_FAILED", "guest did not answer").
		WithOperation("op_01JBQ8M7A4C6E8G0J274N6Q8S9").
		WithHint("Wake the machine first.")
	want := "SW_MACHINE_FACTS_FAILED: guest did not answer (operation op_01JBQ8M7A4C6E8G0J274N6Q8S9)\n\nHint: Wake the machine first."
	if got := err.Error(); got != want {
		t.Fatalf("error %q, want %q", got, want)
	}
	if got := OperationID(err); got != "op_01JBQ8M7A4C6E8G0J274N6Q8S9" {
		t.Fatalf("OperationID() = %q", got)
	}

	alreadyNamed := New("SW_UNDO_NO_COMPENSATION", "op_1 cannot be undone by Forge").
		WithOperation("op_1")
	if got, want := alreadyNamed.Error(), "SW_UNDO_NO_COMPENSATION: op_1 cannot be undone by Forge"; got != want {
		t.Fatalf("already-named error %q, want %q", got, want)
	}
	if got := OperationID(alreadyNamed); got != "op_1" {
		t.Fatalf("OperationID(alreadyNamed) = %q", got)
	}
	if got := OperationID(errors.New("plain")); got != "" {
		t.Fatalf("OperationID(plain) = %q, want empty", got)
	}
}
