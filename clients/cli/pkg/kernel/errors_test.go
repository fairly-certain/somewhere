package kernel

import (
	"encoding/json"
	"testing"
)

func TestErrorRetryableJSONRoundTrip(t *testing.T) {
	orig := (&Error{
		Code:    CodeAuthorityUnavailable,
		Reason:  "SW_DAEMON_RESTARTING",
		Message: "swd is restarting",
	}).WithRetryable(true, 250)

	raw, err := json.Marshal(orig)
	if err != nil {
		t.Fatalf("marshal kernel.Error: %v", err)
	}
	var decoded Error
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal kernel.Error: %v", err)
	}
	if !decoded.Retryable || decoded.RetryAfterMs != 250 {
		t.Fatalf("got retryable=%v retry_after_ms=%d, want true, 250 (json=%s)", decoded.Retryable, decoded.RetryAfterMs, raw)
	}

	// Non-retryable errors omit retry fields cleanly.
	nonRetry := &Error{Code: CodeFailed, Reason: "SW_FAILED", Message: "boom"}
	rawNon, err := json.Marshal(nonRetry)
	if err != nil {
		t.Fatalf("marshal non-retryable: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(rawNon, &m); err != nil {
		t.Fatal(err)
	}
	if _, has := m["retryable"]; has {
		t.Fatalf("expected retryable omitted when false, got %s", rawNon)
	}
	if _, has := m["retry_after_ms"]; has {
		t.Fatalf("expected retry_after_ms omitted when zero, got %s", rawNon)
	}
}
