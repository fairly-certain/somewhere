package fleetview

import (
	"context"
	"sync"
	"time"
)

// Snapshotter is what the dashboard reads from forged views.
type Snapshotter interface {
	Snapshot(context.Context) (Snapshot, error)
}

// cache serves one fleet snapshot to every viewer for TTL and collapses
// concurrent refreshes into a single collection, so a page open in several
// browsers never fans out more than one round trip per TTL.
type cache struct {
	source Snapshotter
	ttl    time.Duration
	now    func() time.Time
	demo   bool

	mu         sync.Mutex
	snapshot   Snapshot
	err        error
	fetched    time.Time
	inflight   chan struct{}
	generation uint64
	ctx        context.Context
}

func newCache(source Snapshotter, ttl time.Duration, now func() time.Time, demo bool) *cache {
	if now == nil {
		now = time.Now
	}
	return &cache{source: source, ttl: ttl, now: now, demo: demo}
}

// invalidate forces the next get to collect again.
func (c *cache) invalidate() {
	c.mu.Lock()
	c.fetched = time.Time{}
	c.generation++
	c.mu.Unlock()
}

// get returns the cached snapshot when it is fresh, otherwise refreshes it.
// Callers arriving during a refresh wait for that refresh instead of starting
// another one.
func (c *cache) get(ctx context.Context, force bool) (Snapshot, error) {
	for {
		c.mu.Lock()
		if !force && !c.fetched.IsZero() && c.now().Sub(c.fetched) < c.ttl {
			snapshot, err := c.snapshot, c.err
			c.mu.Unlock()
			return snapshot, err
		}
		if c.inflight != nil {
			wait := c.inflight
			c.mu.Unlock()
			select {
			case <-wait:
				force = false
				continue
			case <-ctx.Done():
				return Snapshot{}, ctx.Err()
			}
		}
		done := c.startLocked(ctx)
		c.mu.Unlock()
		select {
		case <-done:
			force = false
		case <-ctx.Done():
			return Snapshot{}, ctx.Err()
		}
	}
}

// peek never waits for collection. The page can render the previous snapshot
// (or a loading state) while a shared, bounded refresh runs independently.
func (c *cache) peek() (Snapshot, error, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.inflight == nil && (c.fetched.IsZero() || c.now().Sub(c.fetched) >= c.ttl) {
		ctx := c.ctx
		if ctx == nil {
			ctx = context.Background()
		}
		c.startLocked(ctx)
	}
	return c.snapshot, c.err, c.inflight != nil
}

// peekOrWait triggers a background refresh when expired (like peek), then waits up to
// grace for an in-flight refresh to finish. When the backing source is fast (typical local
// swd view reads), warm polling tabs receive the settled snapshot directly without an
// intermediate refreshing=true round-trip, allowing 304 Not Modified on unchanged fleets.
func (c *cache) peekOrWait(ctx context.Context, grace time.Duration) (Snapshot, error, bool) {
	c.mu.Lock()
	if c.inflight == nil && (c.fetched.IsZero() || c.now().Sub(c.fetched) >= c.ttl) {
		bgCtx := c.ctx
		if bgCtx == nil {
			bgCtx = context.Background()
		}
		c.startLocked(bgCtx)
	}
	wait := c.inflight
	if wait == nil || grace <= 0 {
		snap, err := c.snapshot, c.err
		c.mu.Unlock()
		return snap, err, wait != nil
	}
	c.mu.Unlock()

	timer := time.NewTimer(grace)
	defer timer.Stop()
	select {
	case <-wait:
	case <-timer.C:
	case <-ctx.Done():
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	return c.snapshot, c.err, c.inflight != nil || c.fetched.IsZero()
}

// startLocked requires mu. Invalidations during collection prevent that result
// from becoming fresh, so an action cannot be hidden by an older in-flight scan.
func (c *cache) startLocked(ctx context.Context) chan struct{} {
	done := make(chan struct{})
	c.inflight = done
	generation := c.generation
	go func() {
		ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		snapshot, err := c.source.Snapshot(ctx)
		if err == nil {
			snapshot = normalizeSnapshot(snapshot, c.demo)
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		if generation == c.generation {
			if err == nil {
				c.snapshot = snapshot
			}
			c.err, c.fetched = err, c.now()
		}
		c.inflight = nil
		close(done)
	}()
	return done
}

func normalizeSnapshot(s Snapshot, demo bool) Snapshot {
	if s.Source == "" {
		if demo {
			s.Source = SourceDemo
		} else {
			s.Source = SourceLive
		}
	}
	if s.Hosts == nil {
		s.Hosts = []Host{}
	}
	if len(s.Issues) == 0 {
		s.Issues = DeriveIssues(s, nil)
	}
	s.Revision = SnapshotRevision(s)
	return s
}
