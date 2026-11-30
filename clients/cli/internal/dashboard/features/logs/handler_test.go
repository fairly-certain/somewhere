package logs

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type failedSource struct{ calls int }

func (s *failedSource) Logs(context.Context, string, string, Options) (Batch, error) {
	s.calls++
	return Batch{}, errors.New("sleeping guests are not woken")
}
func TestLogStreamsAreBoundedAndCancelled(t *testing.T) {
	source := &failedSource{}
	handler := Handler{Source: source, slots: make(chan struct{}, 8)}
	for range 8 {
		handler.slots <- struct{}{}
	}
	recorder := httptest.NewRecorder()
	handler.stream(recorder, httptest.NewRequest(http.MethodGet, "/logs?components=api", nil))
	if recorder.Code != http.StatusTooManyRequests || source.calls != 0 {
		t.Fatalf("limit code=%d calls=%d", recorder.Code, source.calls)
	}
	<-handler.slots
	recorder = httptest.NewRecorder()
	handler.stream(recorder, httptest.NewRequest(http.MethodGet, "/logs?components=../../private", nil))
	if recorder.Code != http.StatusBadRequest || source.calls != 0 {
		t.Fatal("invalid log path accepted")
	}
	recorder = httptest.NewRecorder()
	handler.stream(recorder, httptest.NewRequest(http.MethodGet, "/logs?components=api", nil))
	if !strings.Contains(recorder.Body.String(), "event: failure") || source.calls != 1 || len(handler.slots) != 7 {
		t.Fatalf("stream=%s calls=%d slots=%d", recorder.Body.String(), source.calls, len(handler.slots))
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	handler.Lifetime = ctx
	recorder = httptest.NewRecorder()
	handler.stream(recorder, httptest.NewRequest(http.MethodGet, "/logs?components=api", nil).WithContext(ctx))
	if source.calls != 1 {
		t.Fatal("cancelled stream polled a guest")
	}
}
