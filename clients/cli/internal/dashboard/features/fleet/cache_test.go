package fleetview

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestColdPageDoesNotWaitForFleet(t *testing.T) {
	source := &fakeFleet{snapshot: sampleSnapshot(), block: make(chan struct{})}
	defer close(source.block)
	server := newTestServer(t, source, time.Minute)
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- get(t, server, "/") }()
	select {
	case response := <-done:
		if !strings.Contains(response.Body.String(), "Loading fleet") || strings.Contains(response.Body.String(), "No hosts yet") {
			t.Fatalf("unexpected cold page: %s", response.Body.String())
		}
	case <-time.After(time.Second):
		t.Fatal("page waited for blocked fleet")
	}
}

func TestStaleSnapshotRemainsVisibleDuringRefresh(t *testing.T) {
	source := &fakeFleet{snapshot: sampleSnapshot(), block: make(chan struct{})}
	cache := newCache(source, time.Minute, nil, false)
	cache.snapshot = sampleSnapshot()
	cache.fetched = time.Now().Add(-time.Hour)
	snapshot, err, updating := cache.peek()
	if err != nil || !updating || len(snapshot.Hosts) != 2 {
		t.Fatalf("stale snapshot lost: %+v %v %v", snapshot, err, updating)
	}
	cache.mu.Lock()
	done := cache.inflight
	cache.mu.Unlock()
	// A second viewer shares the same refresh.
	_, _, _ = cache.peek()
	close(source.block)
	<-done
	if source.calls.Load() != 1 {
		t.Fatalf("duplicate refreshes: %d", source.calls.Load())
	}
}

type cancelledFleet struct{ started chan struct{} }

func (f cancelledFleet) Snapshot(ctx context.Context) (Snapshot, error) {
	close(f.started)
	<-ctx.Done()
	return Snapshot{}, ctx.Err()
}

func TestBackgroundRefreshUsesServerLifetime(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	source := cancelledFleet{started: make(chan struct{})}
	server, err := New(Options{Context: ctx, Fleet: source})
	if err != nil {
		t.Fatal(err)
	}
	get(t, server, "/")
	<-source.started
	server.cache.mu.Lock()
	done := server.cache.inflight
	server.cache.mu.Unlock()
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("collection did not stop with server")
	}
}

func TestInvalidationDiscardsAnOlderInflightSnapshot(t *testing.T) {
	source := &fakeFleet{snapshot: sampleSnapshot(), block: make(chan struct{})}
	cache := newCache(source, time.Minute, nil, false)
	_, _, _ = cache.peek()
	cache.mu.Lock()
	done := cache.inflight
	cache.mu.Unlock()
	cache.invalidate()
	close(source.block)
	<-done
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if !cache.fetched.IsZero() || !cache.snapshot.GeneratedAt.IsZero() {
		t.Fatal("a scan started before the action became fresh")
	}
}

func TestFailedRefreshRetainsLastSnapshot(t *testing.T) {
	source := &fakeFleet{err: context.DeadlineExceeded}
	cache := newCache(source, time.Minute, nil, false)
	cache.snapshot = sampleSnapshot()
	snapshot, err := cache.get(context.Background(), true)
	if err == nil || len(snapshot.Hosts) != 2 {
		t.Fatalf("failed refresh discarded last snapshot: %+v %v", snapshot, err)
	}
}
