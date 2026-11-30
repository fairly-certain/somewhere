package backend

import (
	"context"
	"testing"
)

func TestTransitionOperationRoundTrip(t *testing.T) {
	if got := TransitionOperation(context.Background()); got != "" {
		t.Fatalf("empty context returned %q", got)
	}
	ctx := WithTransitionOperation(context.Background(), "op_01TEST")
	if got := TransitionOperation(ctx); got != "op_01TEST" {
		t.Fatalf("TransitionOperation = %q, want op_01TEST", got)
	}
}
