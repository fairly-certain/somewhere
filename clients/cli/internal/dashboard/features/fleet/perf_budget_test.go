package fleetview

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func benchmarkHealthySnapshot(hostCount, machinesPerHost int) Snapshot {
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	hosts := make([]Host, 0, hostCount)
	for h := range hostCount {
		machines := make([]Machine, 0, machinesPerHost)
		for m := range machinesPerHost {
			machines = append(machines, Machine{
				Name:          fmt.Sprintf("vm-%02d-%02d", h, m),
				Provider:      "firecracker",
				State:         "running",
				SwVersion:     "v0.25.0",
				VersionStatus: "current",
				Idle:          "5m",
				SleepAction:   "kept",
				Health: &Health{
					API:           "up",
					Frontend:      "up",
					MemoryUsedMB:  2048,
					MemoryTotalMB: 8192,
				},
			})
		}
		hosts = append(hosts, Host{
			Source:      fmt.Sprintf("host-%02d", h),
			Name:        fmt.Sprintf("host-%02d", h),
			Local:       h == 0,
			Backend:     "firecracker",
			SwVersion:   "v0.25.0",
			CollectedAt: now,
			Status:      StatusOK,
			Machines:    machines,
		})
	}
	return Snapshot{Source: SourceLive, GeneratedAt: now, Hosts: hosts}
}

// TestDeriveIssuesHealthyFleetConstantAllocs guards the lazy fast-path in DeriveIssues:
// scaling from 10 to 200 healthy machines must stay zero-allocation (never allocating
// slices/maps or computing host/machine keys for healthy rows).
func TestDeriveIssuesHealthyFleetConstantAllocs(t *testing.T) {
	small := benchmarkHealthySnapshot(2, 5)
	large := benchmarkHealthySnapshot(10, 20)

	smallAllocs := testing.AllocsPerRun(25, func() {
		if issues := DeriveIssues(small, nil); len(issues) != 0 {
			t.Fatalf("expected 0 issues, got %d", len(issues))
		}
	})
	largeAllocs := testing.AllocsPerRun(25, func() {
		if issues := DeriveIssues(large, nil); len(issues) != 0 {
			t.Fatalf("expected 0 issues, got %d", len(issues))
		}
	})
	if smallAllocs != 0 || largeAllocs != 0 {
		t.Fatalf("healthy DeriveIssues must allocate 0 times (10 machines=%.1f, 200 machines=%.1f)", smallAllocs, largeAllocs)
	}
}

// TestDeriveIssuesLargeFleetAllocBudget catches allocation regressions on a 200-machine
// fleet with mixed drift and stuck issues (baseline: 74 allocs/op).
func TestDeriveIssuesLargeFleetAllocBudget(t *testing.T) {
	snap := benchmarkLargeSnapshot(10, 20)
	allocs := testing.AllocsPerRun(20, func() {
		if issues := DeriveIssues(snap, nil); len(issues) == 0 {
			t.Fatal("expected issues")
		}
	})
	const maxAllocs = 100
	if allocs > maxAllocs {
		t.Fatalf("DeriveIssues(200 machines) allocated %.1f times, budget <= %d", allocs, maxAllocs)
	}
}

// TestSnapshotRevisionAllocBudget guards the streaming SHA-256 encoder in SnapshotRevision
// against regressing into large intermediate byte-slice buffers or per-machine deep copies
// (baseline: 15 allocs/op on 200 machines).
func TestSnapshotRevisionAllocBudget(t *testing.T) {
	snap := benchmarkLargeSnapshot(10, 20)
	snap.Issues = DeriveIssues(snap, nil)
	allocs := testing.AllocsPerRun(10, func() {
		if rev := SnapshotRevision(snap); rev == "" {
			t.Fatal("empty revision")
		}
	})
	const maxAllocs = 30
	if allocs > maxAllocs {
		t.Fatalf("SnapshotRevision(200 machines) allocated %.1f times, budget <= %d", allocs, maxAllocs)
	}
}

// TestETagMatchingAndFragmentETagAllocBudgets enforces zero-allocation If-None-Match
// parsing and stack-buffered weak FragmentETag generation.
func TestETagMatchingAndFragmentETagAllocBudgets(t *testing.T) {
	headers := []string{`"x,*,y"`, `"other", W/"0123456789abcdef"`}
	target := `W/"0123456789abcdef"`
	matchAllocs := testing.AllocsPerRun(100, func() {
		if !ETagMatches(headers, target) {
			t.Fatal("expected match")
		}
	})
	if matchAllocs != 0 {
		t.Fatalf("ETagMatches allocated %.1f times, want 0", matchAllocs)
	}

	etagAllocs := testing.AllocsPerRun(100, func() {
		if tag := FragmentETag("0123456789abcdef", false, false, false, true, "", 0); tag == "" {
			t.Fatal("empty etag")
		}
	})
	// Stack buffer fast-path allocates only the returned string (1 alloc; allow 2 under -race).
	if etagAllocs > 2 {
		t.Fatalf("FragmentETag fast-path allocated %.1f times, budget <= 2", etagAllocs)
	}
}

// TestDashboard304SavesOver99PercentOfFragmentAllocs verifies that conditional GETs on
// /fragment/fleet and /api/fleet stay lean and avoid full HTML/JSON rendering overhead.
func TestDashboard304SavesOver99PercentOfFragmentAllocs(t *testing.T) {
	snap := benchmarkLargeSnapshot(5, 10)
	server, err := New(Options{Fleet: &fakeFleet{snapshot: snap}, Refresh: time.Hour, Version: "v0.25.0"})
	if err != nil {
		t.Fatal(err)
	}
	warmAPI := httptest.NewRecorder()
	server.ServeHTTP(warmAPI, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7070/api/fleet", nil))
	apiETag := warmAPI.Header().Get("ETag")

	warmFrag := httptest.NewRecorder()
	server.ServeHTTP(warmFrag, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7070/fragment/fleet", nil))
	fragETag := warmFrag.Header().Get("ETag")

	frag200Allocs := testing.AllocsPerRun(5, func() {
		rec := httptest.NewRecorder()
		server.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7070/fragment/fleet", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d", rec.Code)
		}
	})
	frag304Allocs := testing.AllocsPerRun(25, func() {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7070/fragment/fleet", nil)
		req.Header.Set("If-None-Match", fragETag)
		rec := httptest.NewRecorder()
		server.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotModified || rec.Body.Len() != 0 {
			t.Fatalf("status=%d len=%d", rec.Code, rec.Body.Len())
		}
	})
	if frag304Allocs > 60 {
		t.Fatalf("/fragment/fleet 304 allocated %.1f times, budget <= 60", frag304Allocs)
	}
	if frag304Allocs*100 >= frag200Allocs {
		t.Fatalf("expected /fragment/fleet 304 (%.1f allocs) to save >99%% vs 200 (%.1f allocs)", frag304Allocs, frag200Allocs)
	}

	api304Allocs := testing.AllocsPerRun(25, func() {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7070/api/fleet", nil)
		req.Header.Set("If-None-Match", apiETag)
		rec := httptest.NewRecorder()
		server.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotModified || rec.Body.Len() != 0 {
			t.Fatalf("status=%d len=%d", rec.Code, rec.Body.Len())
		}
	})
	if api304Allocs > 60 {
		t.Fatalf("/api/fleet 304 allocated %.1f times, budget <= 60", api304Allocs)
	}
}

func BenchmarkDeriveIssuesHealthy200Machines(b *testing.B) {
	snap := benchmarkHealthySnapshot(10, 20)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if issues := DeriveIssues(snap, nil); len(issues) != 0 {
			b.Fatalf("expected 0 issues, got %d", len(issues))
		}
	}
}

func BenchmarkETagMatches(b *testing.B) {
	headers := []string{`"x,*,y"`, `"other", W/"0123456789abcdef"`}
	target := `W/"0123456789abcdef"`
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if !ETagMatches(headers, target) {
			b.Fatal("expected match")
		}
	}
}

func BenchmarkFragmentETag(b *testing.B) {
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if tag := FragmentETag("0123456789abcdef", false, false, false, true, "", 0); tag == "" {
			b.Fatal("empty etag")
		}
	}
}

func BenchmarkSingleTab304PollCycle(b *testing.B) {
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	snap := benchmarkLargeSnapshot(5, 10)
	source := &fakeFleet{snapshot: snap}
	server, err := New(Options{Fleet: source, Refresh: 10 * time.Second, Version: "v0.25.0", Now: func() time.Time { return now }})
	if err != nil {
		b.Fatal(err)
	}
	warm := httptest.NewRecorder()
	server.ServeHTTP(warm, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7070/fragment/fleet", nil))
	// Wait for initial cold background refresh to settle.
	warmAPI := httptest.NewRecorder()
	server.ServeHTTP(warmAPI, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7070/api/fleet", nil))
	warm2 := httptest.NewRecorder()
	server.ServeHTTP(warm2, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7070/fragment/fleet", nil))
	etag := warm2.Header().Get("ETag")

	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		now = now.Add(11 * time.Second)
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7070/fragment/fleet", nil)
		req.Header.Set("If-None-Match", etag)
		rec := httptest.NewRecorder()
		server.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotModified {
			b.Fatalf("expected 304 on single-tab expired poll, got %d", rec.Code)
		}
	}
}
